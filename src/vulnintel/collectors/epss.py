"""FIRST EPSS (Exploit Prediction Scoring System) collector.

Scores only the CVEs already in the database, in batches, via the FIRST API.
Docs: https://www.first.org/epss/api
"""

from __future__ import annotations

import sqlite3
from typing import Iterable, Iterator

from .. import db
from ..http import RateLimiter, session

API = "https://api.first.org/data/v1/epss"
BATCH = 100
SOURCE = "first-epss"


def known_cves(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        """SELECT cve_id FROM vulns
           UNION SELECT cve_id FROM kev
           UNION SELECT cve_id FROM advisory_cves"""
    ).fetchall()
    return sorted(r[0] for r in rows)


def fetch(cves: list[str]) -> Iterator[dict]:
    http = session()
    limiter = RateLimiter(1.0)
    for i in range(0, len(cves), BATCH):
        limiter.wait()
        resp = http.get(API, params={"cve": ",".join(cves[i : i + BATCH])}, timeout=60)
        resp.raise_for_status()
        yield resp.json()


def parse(page: dict) -> Iterator[dict]:
    for row in page.get("data", []):
        yield {
            "cve_id": row.get("cve"),
            "score": float(row["epss"]) if row.get("epss") is not None else None,
            "percentile": float(row["percentile"]) if row.get("percentile") is not None else None,
            "score_date": row.get("date"),
        }


def ingest(conn: sqlite3.Connection, records: Iterable[dict]) -> int:
    now = db.utcnow()
    count = 0
    for r in records:
        if not r.get("cve_id"):
            continue
        conn.execute(
            "INSERT OR REPLACE INTO epss VALUES (?, ?, ?, ?)",
            (r["cve_id"], r["score"], r["percentile"], r["score_date"]),
        )
        db.record_provenance(conn, r["cve_id"], "epss", SOURCE, r["score"], now)
        count += 1
    conn.commit()
    return count


def collect(conn: sqlite3.Connection, pages: Iterable[dict] | None = None) -> int:
    run = db.start_run(conn, SOURCE)
    try:
        total = 0
        for page in pages if pages is not None else fetch(known_cves(conn)):
            total += ingest(conn, parse(page))
        db.finish_run(conn, run, total)
        return total
    except Exception:
        db.finish_run(conn, run, 0, "error")
        raise
