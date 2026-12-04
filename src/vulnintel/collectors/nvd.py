"""NVD CVE API 2.0 collector.

Docs: https://nvd.nist.gov/developers/vulnerabilities
Without an API key NVD allows 5 requests per 30 seconds; with one (NVD_API_KEY) it allows 50.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Iterable, Iterator

from .. import db
from ..http import RateLimiter, env, session

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_WINDOW = timedelta(days=120)  # NVD rejects date ranges longer than 120 days
SOURCE = "nvd"

# Preference order when a CVE carries several CVSS versions.
METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

# CVSS v2 has "authentication" instead of "privilegesRequired"; map it to the v3 vocabulary.
V2_AUTH = {"NONE": "NONE", "SINGLE": "LOW", "MULTIPLE": "HIGH"}


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def fetch(since: datetime, until: datetime | None = None) -> Iterator[dict]:
    """Yield raw NVD API pages for CVEs modified between `since` and `until`."""
    until = until or datetime.now(timezone.utc)
    key = env("NVD_API_KEY")
    http = session()
    if key:
        http.headers["apiKey"] = key
    limiter = RateLimiter(0.7 if key else 6.5)

    start = since
    while start < until:
        end = min(start + MAX_WINDOW, until)
        index = 0
        while True:
            limiter.wait()
            resp = http.get(
                API,
                params={
                    "lastModStartDate": _fmt(start),
                    "lastModEndDate": _fmt(end),
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": index,
                },
                timeout=120,
            )
            resp.raise_for_status()
            page = resp.json()
            yield page
            index += page.get("resultsPerPage", 0)
            if not page.get("resultsPerPage") or index >= page.get("totalResults", 0):
                break
        start = end


def _english(items: Iterable[dict]) -> str | None:
    for item in items or []:
        if item.get("lang") == "en":
            return item.get("value")
    return None


def _best_metric(metrics: dict) -> tuple[str, dict] | None:
    """Pick the newest CVSS version, preferring NVD's Primary score within it."""
    for key in METRIC_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        return key, (primary or entries)[0]
    return None


def _cpe_parts(criteria: str) -> tuple[str | None, str | None]:
    # cpe:2.3:a:vendor:product:version:...
    parts = criteria.split(":")
    if len(parts) > 5:
        return parts[3], parts[4]
    return None, None


def _version_spec(match: dict) -> str | None:
    bounds = []
    for key, op in (
        ("versionStartIncluding", ">="),
        ("versionStartExcluding", ">"),
        ("versionEndIncluding", "<="),
        ("versionEndExcluding", "<"),
    ):
        if match.get(key):
            bounds.append(f"{op}{match[key]}")
    if bounds:
        return ",".join(bounds)
    version = match.get("criteria", "").split(":")[5:6]
    if version and version[0] not in ("*", "-"):
        return f"={version[0]}"
    return None


def parse(page: dict) -> Iterator[dict]:
    """Normalize one NVD API page into vuln records."""
    for item in page.get("vulnerabilities", []):
        cve = item.get("cve", {})
        record = {
            "cve_id": cve.get("id"),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "nvd_status": cve.get("vulnStatus"),
            "description": _english(cve.get("descriptions")),
            "cvss_version": None,
            "cvss_score": None,
            "cvss_vector": None,
            "severity": None,
            "attack_vector": None,
            "privileges_required": None,
            "user_interaction": None,
            "cwes": [],
            "products": [],
        }

        best = _best_metric(cve.get("metrics", {}))
        if best:
            key, metric = best
            data = metric.get("cvssData", {})
            record.update(
                cvss_version=data.get("version"),
                cvss_score=data.get("baseScore"),
                cvss_vector=data.get("vectorString"),
                severity=data.get("baseSeverity") or metric.get("baseSeverity"),
                attack_vector=data.get("attackVector") or data.get("accessVector"),
                privileges_required=data.get("privilegesRequired")
                or V2_AUTH.get(data.get("authentication")),
                user_interaction=data.get("userInteraction"),
            )

        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                value = desc.get("value")
                if value and value.startswith("CWE-") and value not in record["cwes"]:
                    record["cwes"].append(value)

        seen = set()
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable"):
                        continue
                    vendor, product = _cpe_parts(match.get("criteria", ""))
                    row = (vendor, product, _version_spec(match), match.get("criteria"))
                    if row not in seen:
                        seen.add(row)
                        record["products"].append(row)
        yield record


def ingest(conn: sqlite3.Connection, records: Iterable[dict]) -> int:
    now = db.utcnow()
    count = 0
    for r in records:
        if not r.get("cve_id"):
            continue
        conn.execute(
            """INSERT INTO vulns VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(cve_id) DO UPDATE SET
                 published=excluded.published, last_modified=excluded.last_modified,
                 nvd_status=excluded.nvd_status, description=excluded.description,
                 cvss_version=excluded.cvss_version, cvss_score=excluded.cvss_score,
                 cvss_vector=excluded.cvss_vector, severity=excluded.severity,
                 attack_vector=excluded.attack_vector,
                 privileges_required=excluded.privileges_required,
                 user_interaction=excluded.user_interaction, cwes=excluded.cwes""",
            (
                r["cve_id"], r["published"], r["last_modified"], r["nvd_status"],
                r["description"], r["cvss_version"], r["cvss_score"], r["cvss_vector"],
                r["severity"], r["attack_vector"], r["privileges_required"],
                r["user_interaction"], json.dumps(r["cwes"]),
            ),
        )
        conn.execute("DELETE FROM products WHERE cve_id = ? AND source = ?", (r["cve_id"], SOURCE))
        conn.executemany(
            "INSERT OR IGNORE INTO products VALUES (?, ?, ?, ?, ?, ?)",
            [(r["cve_id"], SOURCE, *p) for p in r["products"]],
        )
        db.record_provenance(conn, r["cve_id"], "cvss_score", SOURCE, r["cvss_score"], now)
        db.record_provenance(conn, r["cve_id"], "cvss_vector", SOURCE, r["cvss_vector"], now)
        db.record_provenance(conn, r["cve_id"], "cwes", SOURCE, r["cwes"] or None, now)
        count += 1
    conn.commit()
    return count


def collect(conn: sqlite3.Connection, since: datetime, pages: Iterable[dict] | None = None) -> int:
    run = db.start_run(conn, SOURCE)
    try:
        total = 0
        for page in pages if pages is not None else fetch(since):
            total += ingest(conn, parse(page))
        db.finish_run(conn, run, total)
        return total
    except Exception:
        db.finish_run(conn, run, 0, "error")
        raise
