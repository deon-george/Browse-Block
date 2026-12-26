import json
import os
import subprocess
import time
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import psycopg
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from fastapi.testclient import TestClient
from backend import db, credentials
from backend.app import EXT_ORIGIN, app


class ApiTest(unittest.TestCase):
    def setUp(self):
        dsn = os.getenv("BB_TEST_DATABASE_URL")
        if not dsn:
            self.skipTest("Set BB_TEST_DATABASE_URL to run the PostgreSQL API integration test")

        schema_name = f"browseblock_test_{uuid4().hex}"
        schema = sql.Identifier(schema_name)
        with psycopg.connect(dsn, connect_timeout=5) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(schema))

        def drop_schema():
            with psycopg.connect(dsn, connect_timeout=5) as conn:
                conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(schema))

        self.addCleanup(drop_schema)
        test_dsn = make_conninfo(dsn, options=f"-csearch_path={schema_name}")
        self.enterContext(patch.object(db, "DSN", test_dsn))

    def test_browser_activity_keeps_latest_private_snapshot_and_counts_threats(self):
        path = "/api/browser-activity"
        headers = {"origin": EXT_ORIGIN}
        now_ms = time.time_ns() // 1_000_000
        snapshot = {
            "timestamp": now_ms, "localBytes": 20, "systemMemory": None,
            "drives": [{"type": "fixed", "capacity": 1000, "available": None}],
            "tabs": {"count": 1, "rows": [{"active": True, "resources": 12}]},
            "resourceScope": "accessible-frames", "modelMemoryBytes": 512,
        }
        with TestClient(app, base_url="http://127.0.0.1") as client:
            self.assertEqual(client.get(path).json(), {"snapshot": None, "threats": {}})
            self.assertEqual(client.post(path, json=snapshot).status_code, 403)
            self.assertEqual(client.post(path, json=snapshot, headers=headers).status_code, 200)
            older = {**snapshot, "timestamp": now_ms - 1, "localBytes": 0}
            older.pop("resourceScope")
            self.assertEqual(client.post(path, json=older, headers=headers).status_code, 200)
            extra = {**snapshot, "tabs": {"count": 1, "rows": [
                {"active": True, "resources": 12, "url": "https://example.test/"}
            ]}}
            self.assertEqual(client.post(path, json=extra, headers=headers).status_code, 422)

            for module, verdict in [(2, "High Threat"), (2, "Suspicious"), (10, "Sentry ID match")]:
                report = dict(id=str(uuid4()), kind="incident", timestamp=now_ms, module=module,
                              verdict=verdict, target="example.test", reason="test",
                              action="Detected", outcome="Recorded", evidence={})
                self.assertEqual(client.post("/api/reports", json=report, headers=headers).status_code, 200)
            self.assertEqual(client.get(path).json(), {"snapshot": snapshot, "threats": {"2": 1, "10": 1}})
            self.assertEqual(len(client.get("/api/history").json()["items"]), 3)
            filtered = client.get("/api/history?threats_only=true").json()
            self.assertCountEqual([item["verdict"] for item in filtered["items"]], ["High Threat", "Sentry ID match"])
            self.assertEqual(sum(row["count"] for row in filtered["totals"]), 2)
            module_reports = client.get("/api/history?threats_only=true&module=2").json()["items"]
            self.assertEqual([item["verdict"] for item in module_reports], ["High Threat"])

    def test_incident_history_is_limited_to_seven_days_and_expired_rows_are_purged(self):
        now_ms = time.time_ns() // 1_000_000
        expired_id = str(uuid4())
        recent_id = str(uuid4())
        expired_ts = now_ms - db.REPORT_RETENTION_MS - 1
        recent = {
            "id": recent_id, "timestamp": now_ms, "kind": "incident", "module": 2,
            "verdict": "Suspicious", "target": "recent.test", "reason": "test",
            "action": "Detected", "outcome": "Recorded", "evidence": {},
        }
        with TestClient(app, base_url="http://127.0.0.1") as client:
            with db.connection() as conn:
                conn.execute(
                    "INSERT INTO incidents(id,ts,module,payload,revision) VALUES(%s,%s,%s,%s,%s)",
                    (expired_id, expired_ts, 2, Jsonb({"id": expired_id, "timestamp": expired_ts}), 0),
                )
            headers = {"origin": EXT_ORIGIN}
            self.assertEqual(client.post("/api/reports", json=recent, headers=headers).status_code, 200)
            self.assertEqual(
                [item["id"] for item in client.get("/api/history").json()["items"]],
                [recent_id],
            )
            db.purge_expired_incidents(now_ms=now_ms)
            with db.connection() as conn:
                remaining = conn.execute("SELECT id FROM incidents").fetchall()
            self.assertEqual(remaining, [(recent_id,)])

    def test_ingestion_history_explanation_and_inventory(self):
        result = subprocess.check_output(['node', 'tests/extension.mjs', '--fixture'], text=True)
        report, legitimate, usage, scripts, credential_reports = json.loads(result.splitlines()[-1])
        with TestClient(app, base_url='http://127.0.0.1', backend_options={'use_uvloop': find_spec('uvloop') is not None}) as client:
            headers = {'origin': EXT_ORIGIN}
            def post(value):
                return client.post('/api/reports', json=value, headers=headers)
            # Module 1 — warning report ingestion, revision handling, and explanations.
            self.assertEqual(client.post('/api/reports', json=report).status_code, 403)
            self.assertEqual(post(report).status_code, 200)
            self.assertEqual(post(dict(report, revision=0, outcome='Warning requested')).status_code, 200)
            self.assertEqual(post(report).status_code, 200)
            history = client.get('/api/history?module=1').json()
            self.assertEqual(history['totals'][0]['count'], 1)
            item, = history['items']
            self.assertEqual(item['outcome'], 'Warning shown')
            self.assertEqual(item['explanation']['status'], 'Ready')
            self.assertEqual(len(item['explanation']['factors']), 30)
            self.assertEqual(sum(f['observed'] for f in item['explanation']['factors']), 9)
            # Module 6 — revision replay and persisted mining assessment.
            mining = dict(report, id=str(uuid4()), module=6, revision=2, target="site.example",
                          verdict="High Threat", reason="Mining client and pool observed together",
                          action="Observe resources", outcome="Detected",
                          evidence={"signals":{"inline":1,"pool":1},"score":7})
            self.assertEqual(post(mining).status_code, 200)
            self.assertEqual(post(dict(mining,revision=1,verdict="Suspicious",
                                       evidence={"signals":{"pool":1},"score":4})).status_code, 200)
            saved, = client.get('/api/history?module=6').json()['items']
            self.assertEqual(saved['revision'], 2)
            self.assertEqual(saved['miningAnalysis']['cpu'], 'Unknown')
            # Module 5 — persisted evidence, retries and privacy validation.
            frame = dict(report, id=str(uuid4()), module=5, target="site.example", verdict="High Threat",
                         reason="Iframe rule match", action="Block iframe", outcome="Blocked",
                         evidence={"destinationHost": "metamask-etc.com", "ruleId": 1})
            for _ in range(2):
                self.assertEqual(post(frame).status_code, 200)
            stored, = client.get('/api/history?module=5').json()['items']
            self.assertEqual(stored['clickjackingAnalysis']['reputation'], 'Listed')
            self.assertEqual(post(dict(frame, evidence={**frame['evidence'], 'url': 'private'})).status_code, 422)
            # Module 10 — inventory persistence and stale snapshot handling.
            snap = dict(id=report['id'], timestamp=100, kind='inventory', module=10, entries=[{'info': {'name':'Sample'}}])
            self.assertEqual(post(snap).status_code, 200)
            self.assertEqual(post(dict(snap, timestamp=99, entries=[])).status_code, 200)
            self.assertEqual(client.get('/api/inventory').json()['entries'], snap['entries'])
            # Shared by Module 1 and Module 10 — registry, dashboard, and usage.
            self.assertEqual(len(client.get('/api/modules').json()), 10)
            self.assertEqual(client.get('/api/history?module=10').json()['items'], [])
            self.assertEqual(client.get('/api/history?since=' + str(report['timestamp']+1)).json()['items'], [])
            if Path('dashboard/dist/index.html').exists():
                page = client.get('/')
                self.assertIn('<title>BB Web</title>', page.text)
                import re
                script = re.search(r'<script[^>]+src="([^"]+)"', page.text).group(1)
                self.assertEqual(client.get(script).status_code, 200)
            self.assertEqual(client.get('/api/usage').json(), {'total': 0, 'counts': {}})
            self.assertEqual(post(usage).status_code, 200)
            self.assertEqual(post(usage).status_code, 200)
            self.assertEqual(post(dict(usage, revision=usage['revision'] - 1, counts={})).status_code, 200)
            fixture_total = sum(count for actions in usage['counts'].values() for count in actions.values())
            self.assertEqual(client.get('/api/usage').json(), {'total': fixture_total, 'counts': usage['counts']})
            # Module 1 — explanation for a legitimate URL.
            self.assertEqual(post(legitimate).status_code, 200)
            safe = next(i for i in client.get('/api/history?module=1').json()['items'] if i['id'] == legitimate['id'])
            self.assertEqual(safe['explanation']['status'], 'Ready')
            self.assertLess(safe['evidence']['probability'], safe['evidence']['classificationThreshold'])
            # Module 2 — replay, evidence interpretation and independent history.
            for script in scripts:
                self.assertEqual(post(script).status_code, 200)
                self.assertEqual(post(script).status_code, 200)
            items = client.get('/api/history?module=2').json()['items']
            self.assertEqual(len(items), 2)
            self.assertTrue(all(item['scriptAnalysis'] for item in items))
            # Module 3 — valid hostnames, private evidence and domain interpretation.
            credential, = credential_reports
            self.assertEqual(client.post('/api/credentials/assess', json=credential['evidence']).status_code, 403)
            assessment = client.post('/api/credentials/assess', json=credential['evidence'], headers=headers)
            self.assertEqual(assessment.status_code, 200)
            self.assertEqual(assessment.json()['relationship'], 'Cross site')
            listed_host = next(iter(credentials.load_known_shard(0)))
            listed = client.post('/api/credentials/assess',
                                 json={**credential['evidence'], 'destinationHost':listed_host}, headers=headers)
            self.assertEqual(listed.status_code, 200)
            self.assertEqual(listed.json()['reputation'], 'Listed phishing host')
            self.assertEqual(client.post('/api/credentials/assess',
                                         json={**credential['evidence'], 'otp':'secret'}, headers=headers).status_code, 422)
            self.assertEqual(post(dict(credential, evidence={**credential['evidence'], 'otp':'secret'})).status_code, 422)
            self.assertEqual(post(credential).status_code, 200)
            self.assertEqual(post(credential).status_code, 200)
            item, = client.get('/api/history?module=3').json()['items']
            self.assertEqual(item['credentialAnalysis']['relationship'], 'Cross site')
            self.assertTrue(item['credentialAnalysis']['brandMismatch'])
            self.assertEqual(item['credentialAnalysis']['reputation'], 'Unknown')
            # Module 4 — strict storage and history summary.
            hop = {"from": "start.test", "to": "end.test", "type": "HTTP 302",
                   "at": 100, "crossSite": True, "downgrade": False}
            redirect = dict(report, id=str(uuid4()), module=4, target="end.test",
                            evidence=dict(hops=[hop], known=True, probability=.45, interaction=False))
            self.assertEqual(post(dict(redirect, target="wrong.test")).status_code, 422)
            self.assertEqual(post(redirect).status_code, 200)
            stored, = client.get("/api/history?module=4").json()["items"]
            self.assertEqual(stored["redirectAnalysis"], {"domains": 2, "redirects": 1})
            self.assertNotIn('otp', item['evidence'])
        with TestClient(app, base_url='http://127.0.0.1', backend_options={'use_uvloop': find_spec('uvloop') is not None}) as restarted:
            expected = [report, legitimate, mining, frame, credential, redirect, *scripts]
            self.assertCountEqual(
                [item['id'] for item in restarted.get('/api/history').json()['items']],
                [item['id'] for item in expected],
            )

if __name__ == '__main__':
    unittest.main()
