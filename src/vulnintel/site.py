"""Export the database as a static web app: the app shell plus JSON data files.

Layout of the output directory:

    index.html, app.css, app.js   the app (copied from vulnintel/web)
    data/summary.json             counts, tiers, source health, rubric
    data/cves.json                one compact row per CVE in the queue
    data/advisories.json          ICS and government advisories
    data/quality.json             data quality flags
    data/cve/<CVE-ID>.json        full detail for one CVE, loaded on demand
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path

from . import __version__, digest, scoring

DESCRIPTION_LIMIT = 280


def _dump(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":"), default=str))


def _cves(conn: sqlite3.Connection, since: str, since_date: str) -> list[dict]:
    """The queue: everything active in the window, plus every P1/P2 and KEV entry."""
    rows = conn.execute(
        """
        WITH active AS (
            SELECT cve_id FROM vulns WHERE last_modified >= :since OR published >= :since
            UNION SELECT cve_id FROM kev WHERE date_added >= :since_date
            UNION SELECT ac.cve_id FROM advisory_cves ac JOIN advisories a USING (advisory_id)
                  WHERE COALESCE(a.updated, a.published, a.first_seen) >= :since
        ),
        gov AS (
            SELECT ac.cve_id, GROUP_CONCAT(DISTINCT a.agencies) AS agencies
            FROM advisory_cves ac JOIN advisories a USING (advisory_id)
            WHERE a.source != 'cisa-csaf' GROUP BY ac.cve_id
        )
        SELECT s.cve_id, s.score, s.tier, s.is_ot, s.breakdown,
               v.cvss_score, v.severity, v.attack_vector, v.published, v.last_modified,
               v.nvd_status, v.description,
               k.cve_id IS NOT NULL AS in_kev, k.ransomware, k.date_added,
               e.score AS epss, e.percentile AS epss_pct,
               gov.agencies,
               s.cve_id IN (SELECT cve_id FROM active) AS active,
               (SELECT vendor FROM products p WHERE p.cve_id = s.cve_id AND vendor IS NOT NULL
                 ORDER BY CASE p.source WHEN 'cisa-kev' THEN 0 WHEN 'cisa-csaf' THEN 1 ELSE 2 END LIMIT 1) AS vendor,
               (SELECT product FROM products p WHERE p.cve_id = s.cve_id AND product IS NOT NULL
                 ORDER BY CASE p.source WHEN 'cisa-kev' THEN 0 WHEN 'cisa-csaf' THEN 1 ELSE 2 END LIMIT 1) AS product,
               (SELECT MAX(ac.cvss_score) FROM advisory_cves ac WHERE ac.cve_id = s.cve_id) AS advisory_cvss,
               (SELECT MAX(COALESCE(a.updated, a.published, a.first_seen)) FROM advisory_cves ac
                 JOIN advisories a USING (advisory_id) WHERE ac.cve_id = s.cve_id) AS advisory_date
        FROM scores s
        LEFT JOIN vulns v USING (cve_id) LEFT JOIN kev k USING (cve_id)
        LEFT JOIN epss e USING (cve_id) LEFT JOIN gov USING (cve_id)
        WHERE s.cve_id IN (SELECT cve_id FROM active) OR s.tier IN ('P1', 'P2') OR k.cve_id IS NOT NULL
        ORDER BY s.score DESC, s.cve_id
        """,
        {"since": since, "since_date": since_date},
    ).fetchall()

    out = []
    for r in rows:
        desc = r["description"] or ""
        agencies = sorted({a for part in (r["agencies"] or "").split(",") for a in [part.strip()] if a})
        out.append(
            {
                "id": r["cve_id"],
                "score": r["score"],
                "tier": r["tier"],
                "domain": "OT" if r["is_ot"] else "IT",
                "cvss": r["cvss_score"] if r["cvss_score"] is not None else r["advisory_cvss"],
                "severity": r["severity"],
                "av": r["attack_vector"],
                "kev": bool(r["in_kev"]),
                "ransomware": bool(r["ransomware"]),
                "kevAdded": r["date_added"],
                "epss": r["epss"],
                "epssPct": r["epss_pct"],
                "gov": agencies,
                "vendor": r["vendor"],
                "product": r["product"],
                "published": (r["published"] or "")[:10] or None,
                "modified": (r["last_modified"] or r["advisory_date"] or "")[:10] or None,
                "nvdStatus": r["nvd_status"],
                "active": bool(r["active"]),
                "desc": desc[:DESCRIPTION_LIMIT] + ("…" if len(desc) > DESCRIPTION_LIMIT else ""),
                "why": json.loads(r["breakdown"]),
            }
        )
    return out


def _detail(conn: sqlite3.Connection, cve: str) -> dict:
    v = conn.execute("SELECT * FROM vulns WHERE cve_id = ?", (cve,)).fetchone()
    k = conn.execute("SELECT * FROM kev WHERE cve_id = ?", (cve,)).fetchone()
    return {
        "id": cve,
        "description": v["description"] if v else None,
        "cvssVector": v["cvss_vector"] if v else None,
        "cvssVersion": v["cvss_version"] if v else None,
        "privileges": v["privileges_required"] if v else None,
        "userInteraction": v["user_interaction"] if v else None,
        "cwes": json.loads(v["cwes"]) if v and v["cwes"] else [],
        "kev": dict(k) if k else None,
        "products": [
            dict(r)
            for r in conn.execute(
                """SELECT source, vendor, product, version_spec AS versions, cpe FROM products
                   WHERE cve_id = ? ORDER BY source, vendor, product LIMIT 50""",
                (cve,),
            )
        ],
        "advisories": [
            dict(r)
            for r in conn.execute(
                """SELECT a.advisory_id AS id, a.source, a.title, a.agencies, a.url,
                          COALESCE(a.updated, a.published, a.first_seen) AS date,
                          ac.cvss_score AS cvss, ac.cvss_vector AS vector, ac.cwe, ac.remediations
                   FROM advisory_cves ac JOIN advisories a USING (advisory_id)
                   WHERE ac.cve_id = ? ORDER BY date DESC""",
                (cve,),
            )
        ],
        "provenance": [
            dict(r)
            for r in conn.execute(
                "SELECT field, source, value, fetched_at AS fetched FROM provenance WHERE cve_id = ? ORDER BY field, source",
                (cve,),
            )
        ],
    }


def _advisories(conn: sqlite3.Connection, since: str) -> list[dict]:
    rows = conn.execute(
        """SELECT a.advisory_id AS id, a.source, a.title, a.vendor, a.agencies, a.url,
                  COALESCE(a.updated, a.published, a.first_seen) AS date,
                  GROUP_CONCAT(ac.cve_id) AS cves, MAX(ac.cvss_score) AS maxCvss
           FROM advisories a LEFT JOIN advisory_cves ac USING (advisory_id)
           GROUP BY a.advisory_id ORDER BY date DESC"""
    ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item["cves"] = sorted(set((item["cves"] or "").split(","))) if item["cves"] else []
        item["agencies"] = [a for a in (item["agencies"] or "").split(",") if a]
        item["kind"] = "ics" if item["source"] == "cisa-csaf" else "gov"
        item["recent"] = (item["date"] or "") >= since
        out.append(item)
    return out


def _summary(conn: sqlite3.Connection, cves: list[dict], advisories: list[dict], days: int, rubric: dict) -> dict:
    tiers = {t: {"all": 0, "IT": 0, "OT": 0} for t in ("P1", "P2", "P3", "P4")}
    for c in cves:
        if c["active"]:
            tiers[c["tier"]]["all"] += 1
            tiers[c["tier"]][c["domain"]] += 1
    active = [c for c in cves if c["active"]]
    runs = [
        dict(r)
        for r in conn.execute(
            """SELECT source, started, finished, records, status FROM runs
               WHERE id IN (SELECT MAX(id) FROM runs GROUP BY source) ORDER BY source"""
        )
    ]
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": __version__,
        "windowDays": days,
        "counts": {
            "active": len(active),
            "p1": tiers["P1"]["all"],
            "p2": tiers["P2"]["all"],
            "ot": sum(1 for c in active if c["domain"] == "OT"),
            "newKev": sum(1 for c in active if c["kev"] and c["kevAdded"] and c["kevAdded"] >= _date(days)),
            "ics": sum(1 for a in advisories if a["kind"] == "ics" and a["recent"]),
            "gov": sum(1 for a in advisories if a["kind"] == "gov" and a["recent"]),
            "tracked": conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0],
        },
        "tiers": tiers,
        "runs": runs,
        "rubric": {k: v for k, v in rubric.items() if k != "ot"},
        "otVendorCount": len(rubric.get("ot", {}).get("vendors", [])),
    }


def _date(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")


def export(conn: sqlite3.Connection, out_dir: str | Path, days: int = 30, rubric: dict | None = None) -> dict:
    out = Path(out_dir)
    rubric = rubric or scoring.load_rubric()
    since_dt = datetime.now(timezone.utc) - timedelta(days=days)
    since, since_date = since_dt.strftime("%Y-%m-%dT%H:%M:%S"), since_dt.strftime("%Y-%m-%d")

    if (out / "data").exists():
        shutil.rmtree(out / "data")
    web = resources.files("vulnintel").joinpath("web")
    for name in ("index.html", "app.css", "app.js", "favicon.svg"):
        out.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(web.joinpath(name).read_bytes())

    cves = _cves(conn, since, since_date)
    advisories = _advisories(conn, since)
    quality = {
        "disagreements": [dict(r) for r in digest.cvss_disagreements(conn, limit=200)],
        "unanalyzed": [dict(r) for r in digest.unanalyzed_ot(conn, since, limit=200)],
        "threshold": digest.CVSS_DISAGREEMENT,
    }
    summary = _summary(conn, cves, advisories, days, rubric)
    summary["counts"]["flags"] = len(quality["disagreements"]) + len(quality["unanalyzed"])

    _dump(out / "data" / "summary.json", summary)
    _dump(out / "data" / "cves.json", cves)
    _dump(out / "data" / "advisories.json", advisories)
    _dump(out / "data" / "quality.json", quality)
    for c in cves:
        _dump(out / "data" / "cve" / f"{c['id']}.json", _detail(conn, c["id"]))
    (out / ".nojekyll").write_text("")  # serve files as-is on GitHub Pages
    return summary["counts"]
