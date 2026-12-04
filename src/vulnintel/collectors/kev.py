"""CISA Known Exploited Vulnerabilities (KEV) catalog collector."""

from __future__ import annotations

import sqlite3
from typing import Iterable, Iterator

from .. import db
from ..http import session

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SOURCE = "cisa-kev"


def fetch() -> dict:
    resp = session().get(URL, timeout=60)
    resp.raise_for_status()
    return resp.json()


def parse(catalog: dict) -> Iterator[dict]:
    for v in catalog.get("vulnerabilities", []):
        yield {
            "cve_id": v.get("cveID"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "ransomware": 1 if (v.get("knownRansomwareCampaignUse") or "").lower() == "known" else 0,
            "required_action": v.get("requiredAction"),
            "notes": v.get("notes"),
        }


def ingest(conn: sqlite3.Connection, records: Iterable[dict]) -> int:
    now = db.utcnow()
    count = 0
    for r in records:
        if not r.get("cve_id"):
            continue
        conn.execute(
            "INSERT OR REPLACE INTO kev VALUES (?,?,?,?,?,?,?,?,?)",
            (
                r["cve_id"], r["vendor"], r["product"], r["name"], r["date_added"],
                r["due_date"], r["ransomware"], r["required_action"], r["notes"],
            ),
        )
        conn.execute(
            "INSERT OR IGNORE INTO products VALUES (?, ?, ?, ?, NULL, NULL)",
            (r["cve_id"], SOURCE, r["vendor"], r["product"]),
        )
        db.record_provenance(conn, r["cve_id"], "known_exploited", SOURCE, r["date_added"], now)
        count += 1
    conn.commit()
    return count


def collect(conn: sqlite3.Connection, catalog: dict | None = None) -> int:
    run = db.start_run(conn, SOURCE)
    try:
        total = ingest(conn, parse(catalog if catalog is not None else fetch()))
        db.finish_run(conn, run, total)
        return total
    except Exception:
        db.finish_run(conn, run, 0, "error")
        raise
