"""SQLite storage for the triage database."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulns (
    cve_id              TEXT PRIMARY KEY,
    published           TEXT,
    last_modified       TEXT,
    nvd_status          TEXT,
    description         TEXT,
    cvss_version        TEXT,
    cvss_score          REAL,
    cvss_vector         TEXT,
    severity            TEXT,
    attack_vector       TEXT,
    privileges_required TEXT,
    user_interaction    TEXT,
    cwes                TEXT  -- JSON list
);

CREATE TABLE IF NOT EXISTS products (
    cve_id       TEXT NOT NULL,
    source       TEXT NOT NULL,
    vendor       TEXT,
    product      TEXT,
    version_spec TEXT,
    cpe          TEXT,
    UNIQUE (cve_id, source, vendor, product, version_spec, cpe)
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id          TEXT PRIMARY KEY,
    vendor          TEXT,
    product         TEXT,
    name            TEXT,
    date_added      TEXT,
    due_date        TEXT,
    ransomware      INTEGER,
    required_action TEXT,
    notes           TEXT
);

CREATE TABLE IF NOT EXISTS epss (
    cve_id     TEXT PRIMARY KEY,
    score      REAL,
    percentile REAL,
    score_date TEXT
);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    source      TEXT NOT NULL,
    title       TEXT,
    vendor      TEXT,
    published   TEXT,
    updated     TEXT,
    url         TEXT,
    agencies    TEXT,  -- comma-separated, for government advisories
    first_seen  TEXT   -- when this pipeline first collected it
);

CREATE TABLE IF NOT EXISTS advisory_cves (
    advisory_id  TEXT NOT NULL,
    cve_id       TEXT NOT NULL,
    cvss_score   REAL,
    cvss_vector  TEXT,
    cwe          TEXT,
    remediations TEXT,  -- JSON list of CSAF remediation categories
    PRIMARY KEY (advisory_id, cve_id)
);

-- Where each important value came from, so analysts can trace and challenge it.
CREATE TABLE IF NOT EXISTS provenance (
    cve_id     TEXT NOT NULL,
    field      TEXT NOT NULL,
    source     TEXT NOT NULL,
    value      TEXT,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (cve_id, field, source)
);

CREATE TABLE IF NOT EXISTS scores (
    cve_id    TEXT PRIMARY KEY,
    score     REAL NOT NULL,
    tier      TEXT NOT NULL,
    is_ot     INTEGER NOT NULL,
    breakdown TEXT NOT NULL,  -- JSON {factor: points}
    scored_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    source   TEXT NOT NULL,
    started  TEXT NOT NULL,
    finished TEXT,
    records  INTEGER,
    status   TEXT
);

CREATE INDEX IF NOT EXISTS idx_products_cve ON products (cve_id);

CREATE INDEX IF NOT EXISTS idx_advisory_cves_cve ON advisory_cves (cve_id);
CREATE INDEX IF NOT EXISTS idx_scores_tier ON scores (tier, score DESC);
"""


# SQLite treats NULLs as distinct in UNIQUE constraints, so dedupe on NULL-safe expressions.
# Databases created before this index existed may hold duplicates; drop them first.
PRODUCTS_DEDUPE = """
CREATE TEMP VIEW IF NOT EXISTS _products_key AS SELECT rowid AS rid,
    cve_id || '|' || source || '|' || IFNULL(vendor, '') || '|' || IFNULL(product, '') || '|' ||
    IFNULL(version_spec, '') || '|' || IFNULL(cpe, '') AS k FROM products;
DELETE FROM products WHERE rowid NOT IN (SELECT MIN(rid) FROM _products_key GROUP BY k);
CREATE UNIQUE INDEX uq_products ON products (
    cve_id, source, IFNULL(vendor, ''), IFNULL(product, ''), IFNULL(version_spec, ''), IFNULL(cpe, '')
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path: str | Path) -> sqlite3.Connection:
    path = Path(path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    has_index = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'uq_products'"
    ).fetchone()
    if not has_index:
        conn.executescript(PRODUCTS_DEDUPE)
    return conn


def record_provenance(
    conn: sqlite3.Connection, cve_id: str, field: str, source: str, value, fetched_at: str
) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        value = json.dumps(value)
    conn.execute(
        "INSERT OR REPLACE INTO provenance VALUES (?, ?, ?, ?, ?)",
        (cve_id, field, source, value, fetched_at),
    )


def start_run(conn: sqlite3.Connection, source: str) -> int:
    cur = conn.execute(
        "INSERT INTO runs (source, started, status) VALUES (?, ?, 'running')", (source, utcnow())
    )
    conn.commit()
    return cur.lastrowid


def finish_run(conn: sqlite3.Connection, run_id: int, records: int, status: str = "ok") -> None:
    conn.execute(
        "UPDATE runs SET finished = ?, records = ?, status = ? WHERE id = ?",
        (utcnow(), records, status, run_id),
    )
    conn.commit()


def last_success(conn: sqlite3.Connection, source: str) -> str | None:
    row = conn.execute(
        "SELECT started FROM runs WHERE source = ? AND status = 'ok' ORDER BY id DESC LIMIT 1",
        (source,),
    ).fetchone()
    return row["started"] if row else None
