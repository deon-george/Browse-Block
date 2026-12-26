import asyncio
import base64
import hashlib
import json
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import db
# Module 1 — URL phishing explanation dependency.
from .explain import explain
# Module 2 — static script evidence.
from .xss import analyze_xss
# Module 4 — redirect reports.
from .redirects import RedirectEvidence
# Module 5 — iframe layout assessment.
from .clickjacking import assess as assess_clickjacking
# Module 6 — validate mining signals.
from .cryptojacking import assess as assess_mining
# Module 3 — strict credential evidence and offline intelligence.
from .credentials import Evidence as CredentialEvidence, assess as assess_credentials

ROOT = Path(__file__).resolve().parents[1]
manifest = json.loads((ROOT / "extension/manifest.json").read_text())
digest = hashlib.sha256(base64.b64decode(manifest["key"])).hexdigest()[:32]
EXT_ORIGIN = "chrome-extension://" + "".join(chr(97 + int(c, 16)) for c in digest)
MODULES = json.loads((ROOT / "extension/modules.json").read_text())
THREAT_VERDICTS = ["High Threat", "Sentry ID match"]


@asynccontextmanager
async def lifespan(app):
    db.initialize()
    cleanup_task = asyncio.create_task(purge_expired_reports())
    try:
        yield
    finally:
        cleanup_task.cancel()
        with suppress(asyncio.CancelledError):
            await cleanup_task


async def purge_expired_reports():
    while True:
        await asyncio.sleep(db.REPORT_RETENTION_CLEANUP_INTERVAL_SECONDS)
        await asyncio.to_thread(db.purge_expired_incidents)


app = FastAPI(title="BrowseBlock", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=[EXT_ORIGIN], allow_methods=["POST"], allow_headers=["Content-Type"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])


def from_extension(request: Request):
    if request.headers.get("origin") != EXT_ORIGIN:
        raise HTTPException(403, "Expected the local BrowseBlock extension")


class Report(BaseModel):
    id: UUID
    timestamp: int = Field(ge=0, le=2**63 - 1)
    module: int = Field(ge=1, le=10)


# Shared by Modules 1, 2, 3, 4 and 10 — incident payload.
class Incident(Report):
    kind: Literal["incident"]
    revision: int = Field(default=0, ge=0)
    target: str
    verdict: str
    reason: str
    action: str
    outcome: str
    evidence: dict


# Module 10 — extension inventory snapshot payload.
class Inventory(Report):
    kind: Literal["inventory"]
    module: Literal[10]
    entries: list[dict]


# Shared by Modules 1, 2, 3, 4 and 10 — per-installation usage payload.
class Usage(BaseModel):
    kind: Literal["usage"]
    id: UUID
    revision: int = Field(ge=1, le=2**53 - 1)
    counts: dict[
        Annotated[int, Field(ge=1, le=10)],
        dict[Annotated[str, Field(min_length=1, max_length=80)], Annotated[int, Field(ge=0, le=2**53 - 1)]],
    ] = Field(max_length=10)


Metric = Annotated[int, Field(ge=0, le=2**53 - 1)]


class ActivityEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Capacity(ActivityEvidence):
    capacity: Metric
    available: Metric | None


class Drive(Capacity):
    type: Literal["fixed", "removable", "unknown"]


class TabActivity(ActivityEvidence):
    active: bool
    resources: Metric | None
    resourceState: Literal["sleeping", "restricted", "pending"] | None = None


class OpenTabs(ActivityEvidence):
    count: Metric
    rows: list[TabActivity] = Field(max_length=10000)

    @model_validator(mode="after")
    def check_row_count(self):
        if len(self.rows) not in (min(self.count, 100), min(self.count, 10000)):
            raise ValueError("Unexpected number of tab rows")
        return self


class BrowserActivity(ActivityEvidence):
    timestamp: Metric
    localBytes: Metric | None
    systemMemory: Capacity | None
    drives: list[Drive] | None = Field(max_length=32)
    tabs: OpenTabs | None
    resourceScope: Literal["accessible-frames"] | None = None
    modelMemoryBytes: Metric | None = None


@app.post("/api/browser-activity", dependencies=[Depends(from_extension)])
def store_browser_activity(snapshot: BrowserActivity):
    with db.connection() as conn:
        conn.execute("""INSERT INTO browser_activity(slot,ts,payload) VALUES(1,%s,%s)
            ON CONFLICT(slot) DO UPDATE SET ts=excluded.ts,payload=excluded.payload
            WHERE excluded.ts >= browser_activity.ts""",
            (snapshot.timestamp, Jsonb(snapshot.model_dump(mode="json", exclude_unset=True))))
    return {"stored": True}


@app.get("/api/browser-activity")
def browser_activity():
    with db.connection() as conn:
        row = conn.execute("SELECT payload FROM browser_activity WHERE slot=1").fetchone()
        threats = conn.execute("""SELECT module, COUNT(*) FROM incidents
            WHERE ts >= %s AND payload->>'verdict' = ANY(%s)
            GROUP BY module""", (db.report_cutoff_ms(), THREAT_VERDICTS)).fetchall()
    return {"snapshot": row[0] if row else None, "threats": dict(threats)}


# Module 3 — optional bounded, read-only assessment for extension-origin callers.
@app.post('/api/credentials/assess', dependencies=[Depends(from_extension)])
def credential_assessment(evidence: CredentialEvidence):
    return assess_credentials(evidence)


@app.post("/api/reports", dependencies=[Depends(from_extension)])
def ingest(report: Incident | Inventory | Usage):
    data = report.model_dump(mode="json")
    with db.connection() as conn:
        if isinstance(report, Usage):
            conn.execute("""INSERT INTO chrome_usage(id,revision,counts) VALUES(%s,%s,%s)
                ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,counts=excluded.counts
                WHERE excluded.revision > chrome_usage.revision""", (report.id, report.revision, Jsonb(data["counts"])))
        # Module 10 — persist the latest inventory snapshot.
        elif isinstance(report, Inventory):
            conn.execute("""INSERT INTO inventory(slot,ts,payload) VALUES(1,%s,%s)
                ON CONFLICT(slot) DO UPDATE SET ts=excluded.ts,payload=excluded.payload
                WHERE excluded.ts >= inventory.ts""", (report.timestamp, Jsonb(data)))
        else:
            # Module 6 — recompute mining assessment.
            if report.module == 6:
                try:
                    data["miningAnalysis"] = assess_mining(report)
                except ValueError as exc:
                    raise HTTPException(422, "Invalid mining evidence") from exc
            # Module 5 — validate and assess before persistence.
            if report.module == 5:
                try:
                    data["clickjackingAnalysis"] = assess_clickjacking(report)
                except ValueError as exc:
                    raise HTTPException(422, "Invalid clickjacking evidence") from exc
            # Module 4 — validate before storage.
            if report.module == 4:
                try:
                    redirect = RedirectEvidence.model_validate(report.evidence)
                except ValidationError as exc:
                    raise HTTPException(422, "Invalid redirect evidence") from exc
                if redirect.hops[-1].to != report.target:
                    raise HTTPException(422, "Redirect destination mismatch")
                data["redirectAnalysis"] = redirect.summary()
            # Module 3 — reject extra evidence before it can enter PostgreSQL.
            if report.module == 3:
                try:
                    checked = CredentialEvidence.model_validate(report.evidence)
                except ValidationError as exc:
                    raise HTTPException(422, "Invalid credential evidence") from exc
                if checked.pageHost != report.target:
                    raise HTTPException(422, "Credential report target must match the page hostname")
                data['evidence'] = checked.model_dump(mode='json')
            existing = conn.execute("SELECT revision FROM incidents WHERE id=%s", (str(report.id),)).fetchone()
            if existing and existing[0] >= report.revision:
                return {"stored": True}
            # Module 1 — attach the URL model explanation.
            if report.module == 1:
                data["explanation"] = explain(report.evidence)
            # Module 2 — interpret static findings and browser rule matches.
            if report.module == 2:
                data["scriptAnalysis"] = analyze_xss(report.evidence)
            # Module 3 — recompute domain and brand relationships from the allowlisted hostnames.
            if report.module == 3:
                data["credentialAnalysis"] = assess_credentials(checked)
            if report.timestamp < db.report_cutoff_ms():
                return {"stored": True}
            conn.execute("""INSERT INTO incidents(id,ts,module,payload,revision) VALUES(%s,%s,%s,%s,%s)
                ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,revision=excluded.revision
                WHERE excluded.revision > incidents.revision""", (str(report.id), report.timestamp, report.module, Jsonb(data), report.revision))
    return {"stored": True}


@app.get("/api/modules")
def modules():
    return MODULES


# Module 10 — serve the latest inventory snapshot to BB Web.
@app.get("/api/inventory")
def inventory():
    with db.connection() as conn:
        row = conn.execute("SELECT payload FROM inventory WHERE slot=1").fetchone()
    return row[0] if row else {"entries": [], "timestamp": None}


# Shared by Modules 1, 2, 3, 4 and 10 — aggregate browser usage.
@app.get("/api/usage")
def usage():
    with db.connection() as conn:
        rows = conn.execute("SELECT counts FROM chrome_usage").fetchall()
    counts = {}
    for snapshot, in rows:
        for module, actions in snapshot.items():
            totals = counts.setdefault(module, {})
            for action, count in actions.items():
                totals[action] = totals.get(action, 0) + count
    return {"counts": counts, "total": sum(sum(actions.values()) for actions in counts.values())}


# Shared by Modules 1, 2, 3, 4 and 10 — serve incident history.
@app.get("/api/history")
def history(module: int = Query(0, ge=0, le=10), since: int = Query(0, ge=0),
            page: int = Query(0, ge=0, le=1000000), threats_only: bool = False):
    since = max(since, db.report_cutoff_ms())
    where = "WHERE ts >= %s"
    args = [since]
    if module:
        where += " AND module=%s"
        args.append(module)
    if threats_only:
        where += " AND payload->>'verdict' = ANY(%s)"
        args.append(THREAT_VERDICTS)
    with db.connection() as conn:
        rows = conn.execute(f"SELECT payload FROM incidents {where} ORDER BY ts DESC,id DESC LIMIT 26 OFFSET %s",
                        [*args, page * 25]).fetchall()
        totals = conn.execute(f"""SELECT module, payload->>'verdict', payload->>'outcome',
            CAST(ts / 86400000 AS BIGINT), COUNT(*) FROM incidents {where} GROUP BY 1,2,3,4""", args).fetchall()
    return {"items": [row[0] for row in rows[:25]], "more": len(rows) > 25,
            "totals": [dict(module=m, verdict=v, outcome=o, day=d, count=c) for m,v,o,d,c in totals]}


DIST = ROOT / "dashboard/dist"
if DIST.is_dir():
    app.mount("/", StaticFiles(directory=DIST, html=True), name="bb-web")
else:
    @app.get("/", response_class=HTMLResponse)
    def build_hint():
        return "Build BB Web with npm --prefix dashboard run build, then restart the API."
