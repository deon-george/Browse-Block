"""PostgreSQL connection and schema initialization."""
import os

import psycopg

DSN = os.getenv("DATABASE_URL", "postgresql://browseblock@127.0.0.1/browseblock")


def connection():
    return psycopg.connect(DSN, connect_timeout=5)


def initialize():
    with connection() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS incidents
            (id TEXT PRIMARY KEY, ts BIGINT NOT NULL, module INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0, payload JSONB NOT NULL)""")
        db.execute("CREATE INDEX IF NOT EXISTS incidents_time ON incidents(ts DESC, id DESC)")
        db.execute("CREATE TABLE IF NOT EXISTS inventory (slot INTEGER PRIMARY KEY, ts BIGINT, payload JSONB NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS chrome_usage (
            id UUID PRIMARY KEY, revision BIGINT NOT NULL, counts JSONB NOT NULL
        )""")
