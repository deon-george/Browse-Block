"""PostgreSQL connection and schema initialization."""
import os

import psycopg

DSN = os.getenv("DATABASE_URL", "postgresql://browseblock@127.0.0.1/browseblock")


def connection():
    return psycopg.connect(DSN, connect_timeout=5)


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
