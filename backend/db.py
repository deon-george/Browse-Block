"""PostgreSQL connection and schema initialization."""
import os
import time

import psycopg

DSN = os.getenv("DATABASE_URL", "postgresql://browseblock@127.0.0.1/browseblock")
REPORT_RETENTION_DAYS = 7
REPORT_RETENTION_MS = REPORT_RETENTION_DAYS * 24 * 60 * 60 * 1000
REPORT_RETENTION_CLEANUP_INTERVAL_SECONDS = 60 * 60


def report_cutoff_ms(now_ms=None):
    now_ms = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    return now_ms - REPORT_RETENTION_MS


def connection():
    return psycopg.connect(DSN, connect_timeout=5)


def purge_expired_incidents(now_ms=None):
    with connection() as db:
        db.execute("DELETE FROM incidents WHERE ts < %s", (report_cutoff_ms(now_ms),))


def initialize():
    with connection() as db:
        # Shared by Modules 1, 2, 3 and 10 — incident history.
        db.execute("""CREATE TABLE IF NOT EXISTS incidents
            (id TEXT PRIMARY KEY, ts BIGINT NOT NULL, module INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS incidents_time ON incidents(ts DESC, id DESC)")
        # Module 10 — latest installed-extension snapshot.
        db.execute("CREATE TABLE IF NOT EXISTS inventory (slot INTEGER PRIMARY KEY, ts BIGINT, payload JSONB NOT NULL)")
        # Shared by Modules 1, 2, 3 and 10 — cumulative usage snapshots.
        db.execute("""CREATE TABLE IF NOT EXISTS chrome_usage (
            id UUID PRIMARY KEY, revision BIGINT NOT NULL, counts JSONB NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS browser_activity (
            slot INTEGER PRIMARY KEY, ts BIGINT NOT NULL, payload JSONB NOT NULL
        )""")
        db.execute("DELETE FROM incidents WHERE ts < %s", (report_cutoff_ms(),))
