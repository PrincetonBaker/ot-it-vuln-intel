"""CISA ICS advisories collector, from CISA's CSAF 2.0 repository.

Repository: https://github.com/cisagov/CSAF
The repo's changes.csv lists every advisory file, newest first, with its last-change time,
so incremental runs only fetch what changed.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from datetime import datetime
from typing import Iterable, Iterator

from .. import db
from ..http import RateLimiter, session

BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"
SOURCE = "cisa-csaf"


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def changed_since(since: datetime) -> list[str]:
    resp = session().get(BASE + "changes.csv", timeout=60)
    resp.raise_for_status()
    paths = []
    for row in csv.reader(io.StringIO(resp.text)):
        if len(row) != 2:
            continue
        path, ts = row
        if _parse_ts(ts) < since:
            break  # file is newest first
        paths.append(path)
    return paths


def fetch(since: datetime) -> Iterator[dict]:
    http = session()
    limiter = RateLimiter(0.2)
    for path in changed_since(since):
        limiter.wait()
        resp = http.get(BASE + path, timeout=60)
        resp.raise_for_status()
        yield resp.json()


def _walk_products(branches: list[dict], vendor: str | None = None, name: str | None = None):
    """Yield (vendor, product_name, version_spec, product_id) leaves from a CSAF product tree."""
    for branch in branches or []:
        category = branch.get("category")
        v = branch.get("name") if category == "vendor" else vendor
        n = branch.get("name") if category == "product_name" else name
        if "product" in branch:
            version = branch.get("name") if category in ("product_version", "product_version_range") else None
            yield v, n or branch["product"].get("name"), version, branch["product"].get("product_id")
        yield from _walk_products(branch.get("branches"), v, n)


def _advisory_url(doc: dict) -> str | None:
    refs = doc.get("references", [])
    for ref in refs:
        if ref.get("category") == "self" and "cisa.gov" in ref.get("url", ""):
            return ref["url"]
    for ref in refs:
        if "cisa.gov/news-events/ics" in ref.get("url", ""):
            return ref["url"]
    return refs[0]["url"] if refs else None


def parse(advisory: dict) -> dict:
    doc = advisory.get("document", {})
    tracking = doc.get("tracking", {})
    products = list(_walk_products(advisory.get("product_tree", {}).get("branches", [])))
    by_id = {pid: (v, n, ver) for v, n, ver, pid in products}
    vendors = sorted({v for v, *_ in products if v})

    vulns = []
    for v in advisory.get("vulnerabilities", []):
        cve = v.get("cve")
        if not cve:
            continue
        score = vector = None
        for s in v.get("scores", []):
            cvss = s.get("cvss_v4") or s.get("cvss_v3")
            if cvss:
                score, vector = cvss.get("baseScore"), cvss.get("vectorString")
                if s.get("cvss_v3"):  # prefer v3 when both exist, to compare like for like with NVD
                    score, vector = s["cvss_v3"].get("baseScore"), s["cvss_v3"].get("vectorString")
                break
        affected_ids = v.get("product_status", {}).get("known_affected", [])
        vulns.append(
            {
                "cve_id": cve,
                "cvss_score": score,
                "cvss_vector": vector,
                "cwe": (v.get("cwe") or {}).get("id"),
                "remediations": sorted({r.get("category") for r in v.get("remediations", []) if r.get("category")}),
                "products": [by_id[pid] for pid in affected_ids if pid in by_id],
            }
        )

    return {
        "advisory_id": tracking.get("id"),
        "title": doc.get("title"),
        "vendor": ", ".join(vendors) or None,
        "published": tracking.get("initial_release_date"),
        "updated": tracking.get("current_release_date"),
        "url": _advisory_url(doc),
        "vulns": vulns,
    }


def ingest(conn: sqlite3.Connection, advisories: Iterable[dict]) -> int:
    now = db.utcnow()
    count = 0
    for a in advisories:
        if not a.get("advisory_id"):
            continue
        conn.execute(
            """INSERT INTO advisories
               (advisory_id, source, title, vendor, published, updated, url, first_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(advisory_id) DO UPDATE SET
                 title=excluded.title, vendor=excluded.vendor, published=excluded.published,
                 updated=excluded.updated, url=excluded.url""",
            (a["advisory_id"], SOURCE, a["title"], a["vendor"], a["published"], a["updated"], a["url"], now),
        )
        for v in a["vulns"]:
            conn.execute(
                "INSERT OR REPLACE INTO advisory_cves VALUES (?, ?, ?, ?, ?, ?)",
                (a["advisory_id"], v["cve_id"], v["cvss_score"], v["cvss_vector"], v["cwe"], json.dumps(v["remediations"])),
            )
            conn.executemany(
                "INSERT OR IGNORE INTO products VALUES (?, ?, ?, ?, ?, NULL)",
                [(v["cve_id"], SOURCE, vendor, name, version) for vendor, name, version in v["products"]],
            )
            db.record_provenance(conn, v["cve_id"], "cvss_score", SOURCE, v["cvss_score"], now)
            db.record_provenance(conn, v["cve_id"], "cvss_vector", SOURCE, v["cvss_vector"], now)
        count += 1
    conn.commit()
    return count


def collect(conn: sqlite3.Connection, since: datetime, advisories: Iterable[dict] | None = None) -> int:
    run = db.start_run(conn, SOURCE)
    try:
        raw = advisories if advisories is not None else fetch(since)
        total = ingest(conn, (parse(a) for a in raw))
        db.finish_run(conn, run, total)
        return total
    except Exception:
        db.finish_run(conn, run, 0, "error")
        raise
