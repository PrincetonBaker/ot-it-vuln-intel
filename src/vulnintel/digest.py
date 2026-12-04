"""Weekly Markdown digest: what's new, what matters, and where the public data looks wrong."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

FACTOR_LABELS = {
    "kev": "KEV",
    "kev_ransomware": "ransomware",
    "gov_advisory": "FBI/NSA/joint advisory",
    "epss": "EPSS",
    "network": "network",
    "adjacent": "adjacent",
    "no_privileges": "no auth",
    "no_user_interaction": "no UI",
    "cvss": "CVSS",
    "ot": "OT",
    "remote_unauth_check": "remote check",
}

CVSS_DISAGREEMENT = 1.0
UNANALYZED = ("Received", "Awaiting Analysis", "Undergoing Analysis")


def _cell(value) -> str:
    if value is None or value == "":
        return "-"
    return str(value).replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list]) -> list[str]:
    if not rows:
        return ["_Nothing this period._", ""]
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return out + [""]


def _why(breakdown_json: str, limit: int = 4) -> str:
    breakdown = json.loads(breakdown_json)
    top = sorted(breakdown.items(), key=lambda kv: kv[1], reverse=True)[:limit]
    return ", ".join(f"{FACTOR_LABELS.get(k, k)} +{v:g}" for k, v in top)


def _cve_link(cve: str) -> str:
    return f"[{cve}](https://nvd.nist.gov/vuln/detail/{cve})"


def _pct(value) -> str | None:
    return None if value is None else f"{value * 100:.0f}%"


def cvss_disagreements(conn: sqlite3.Connection, limit: int = 25) -> list[sqlite3.Row]:
    """CVEs where NVD's and CISA's CVSS base scores differ by CVSS_DISAGREEMENT or more."""
    return conn.execute(
        """SELECT v.cve_id, v.cvss_score AS nvd, ac.cvss_score AS cisa, ac.advisory_id
           FROM vulns v JOIN advisory_cves ac USING (cve_id)
           WHERE v.cvss_score IS NOT NULL AND ac.cvss_score IS NOT NULL
             AND ABS(v.cvss_score - ac.cvss_score) >= ?
           ORDER BY ABS(v.cvss_score - ac.cvss_score) DESC, v.cve_id LIMIT ?""",
        (CVSS_DISAGREEMENT, limit),
    ).fetchall()


def unanalyzed_ot(conn: sqlite3.Connection, since: str, limit: int = 25) -> list[sqlite3.Row]:
    """CVEs in recent CISA ICS advisories that NVD has not scored yet."""
    placeholders = ",".join("?" for _ in UNANALYZED)
    return conn.execute(
        f"""SELECT DISTINCT ac.cve_id, ac.advisory_id, COALESCE(v.nvd_status, 'not in NVD yet') AS status
            FROM advisory_cves ac JOIN advisories a USING (advisory_id) LEFT JOIN vulns v USING (cve_id)
            WHERE a.source = 'cisa-csaf'
              AND (v.cve_id IS NULL OR v.nvd_status IN ({placeholders}) OR v.cvss_score IS NULL)
              AND COALESCE(a.updated, a.first_seen) >= ?
            ORDER BY ac.cve_id LIMIT ?""",
        (*UNANALYZED, since, limit),
    ).fetchall()


def build(conn: sqlite3.Connection, days: int = 7, top: int = 25, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    since_date = since[:10]

    active = """
        SELECT cve_id FROM vulns WHERE last_modified >= :since OR published >= :since
        UNION SELECT cve_id FROM kev WHERE date_added >= :since_date
        UNION SELECT ac.cve_id FROM advisory_cves ac JOIN advisories a USING (advisory_id)
              WHERE COALESCE(a.updated, a.first_seen) >= :since
    """
    params = {"since": since, "since_date": since_date}

    counts = {
        "tracked": conn.execute("SELECT COUNT(*) FROM scores").fetchone()[0],
        "active": conn.execute(f"SELECT COUNT(*) FROM ({active})", params).fetchone()[0],
        "p1": conn.execute(f"SELECT COUNT(*) FROM scores WHERE tier='P1' AND cve_id IN ({active})", params).fetchone()[0],
        "p2": conn.execute(f"SELECT COUNT(*) FROM scores WHERE tier='P2' AND cve_id IN ({active})", params).fetchone()[0],
        "kev": conn.execute("SELECT COUNT(*) FROM kev WHERE date_added >= ?", (since_date,)).fetchone()[0],
        "ics": conn.execute(
            "SELECT COUNT(*) FROM advisories WHERE source='cisa-csaf' AND COALESCE(updated, first_seen) >= ?", (since,)
        ).fetchone()[0],
        "gov": conn.execute(
            "SELECT COUNT(*) FROM advisories WHERE source!='cisa-csaf' AND COALESCE(published, first_seen) >= ?", (since,)
        ).fetchone()[0],
    }

    lines = [
        f"# Vulnerability Intelligence Digest: {now:%Y-%m-%d}",
        "",
        f"Window: last {days} days (since {since_date}). Generated {now:%Y-%m-%d %H:%M} UTC.",
        "",
        "## At a glance",
        "",
        *_table(
            ["Metric", "Count"],
            [
                ["CVEs with activity this period", counts["active"]],
                ["P1 (act now)", counts["p1"]],
                ["P2 (this sprint)", counts["p2"]],
                ["Added to CISA KEV", counts["kev"]],
                ["CISA ICS advisories (new or updated)", counts["ics"]],
                ["FBI, NSA and joint advisories", counts["gov"]],
                ["CVEs tracked in total", counts["tracked"]],
            ],
        ),
    ]

    rows = conn.execute(
        f"""SELECT s.cve_id, s.score, s.tier, s.is_ot, s.breakdown,
                   v.cvss_score, e.percentile, k.cve_id AS in_kev,
                   (SELECT vendor || ' ' || COALESCE(product, '') FROM products p
                     WHERE p.cve_id = s.cve_id AND vendor IS NOT NULL
                     ORDER BY CASE p.source WHEN 'cisa-kev' THEN 0 WHEN 'cisa-csaf' THEN 1 ELSE 2 END
                     LIMIT 1) AS affected
            FROM scores s
            LEFT JOIN vulns v USING (cve_id) LEFT JOIN epss e USING (cve_id) LEFT JOIN kev k USING (cve_id)
            WHERE s.cve_id IN ({active}) AND s.tier IN ('P1', 'P2')
            ORDER BY s.score DESC, s.cve_id LIMIT :top""",
        {**params, "top": top},
    ).fetchall()
    lines += [
        "## Top priorities",
        "",
        *_table(
            ["CVE", "Score", "Tier", "Domain", "Affected", "KEV", "EPSS pct", "CVSS", "Why"],
            [
                [
                    _cve_link(r["cve_id"]), f"{r['score']:g}", f"**{r['tier']}**", "OT" if r["is_ot"] else "IT",
                    (r["affected"] or "").strip(), "yes" if r["in_kev"] else "", _pct(r["percentile"]),
                    r["cvss_score"], _why(r["breakdown"]),
                ]
                for r in rows
            ],
        ),
    ]

    kev_rows = conn.execute(
        """SELECT k.cve_id, k.vendor, k.product, k.date_added, k.due_date, k.ransomware, s.tier
           FROM kev k LEFT JOIN scores s USING (cve_id)
           WHERE k.date_added >= ? ORDER BY k.date_added DESC, k.cve_id""",
        (since_date,),
    ).fetchall()
    lines += [
        "## New in CISA KEV",
        "",
        *_table(
            ["CVE", "Vendor", "Product", "Added", "Fed due date", "Ransomware", "Tier"],
            [
                [_cve_link(r["cve_id"]), r["vendor"], r["product"], r["date_added"], r["due_date"],
                 "known" if r["ransomware"] else "", r["tier"]]
                for r in kev_rows
            ],
        ),
    ]

    adv_rows = conn.execute(
        """SELECT a.advisory_id, a.title, a.vendor, a.updated, a.url, COUNT(ac.cve_id) AS n,
                  MAX(ac.cvss_score) AS max_cvss
           FROM advisories a LEFT JOIN advisory_cves ac USING (advisory_id)
           WHERE a.source = 'cisa-csaf' AND COALESCE(a.updated, a.first_seen) >= ?
           GROUP BY a.advisory_id ORDER BY max_cvss DESC, a.updated DESC""",
        (since,),
    ).fetchall()
    lines += [
        "## OT: CISA ICS advisories",
        "",
        *_table(
            ["Advisory", "Title", "Vendor", "CVEs", "Max CVSS", "Updated"],
            [
                [f"[{r['advisory_id']}]({r['url']})" if r["url"] else r["advisory_id"], r["title"],
                 r["vendor"], r["n"], r["max_cvss"], (r["updated"] or "")[:10]]
                for r in adv_rows
            ],
        ),
    ]

    gov_rows = conn.execute(
        """SELECT a.advisory_id, a.title, a.url, a.agencies, a.source,
                  COALESCE(a.published, a.first_seen) AS seen,
                  GROUP_CONCAT(ac.cve_id, ', ') AS cves
           FROM advisories a LEFT JOIN advisory_cves ac USING (advisory_id)
           WHERE a.source != 'cisa-csaf' AND COALESCE(a.published, a.first_seen) >= ?
           GROUP BY a.advisory_id ORDER BY seen DESC""",
        (since,),
    ).fetchall()
    lines += [
        "## FBI, NSA and joint advisories",
        "",
        *_table(
            ["Advisory", "Agencies", "CVEs named", "Date"],
            [
                [f"[{(r['title'] or r['advisory_id'])[:90]}]({r['url']})", (r["agencies"] or "").replace(",", ", "),
                 r["cves"] or "none", (r["seen"] or "")[:10]]
                for r in gov_rows
            ],
        ),
    ]

    disagreements = cvss_disagreements(conn)
    unanalyzed = unanalyzed_ot(conn, since)
    lines += [
        "## Data quality flags",
        "",
        "Places where public sources disagree or lag. These are curation leads, not conclusions.",
        "",
        f"**CVSS disagreement of {CVSS_DISAGREEMENT:g} or more between NVD and CISA**",
        "",
        *_table(
            ["CVE", "NVD", "CISA", "Advisory"],
            [[_cve_link(r["cve_id"]), r["nvd"], r["cisa"], r["advisory_id"]] for r in disagreements],
        ),
        "**OT CVEs NVD has not analyzed yet**",
        "",
        *_table(
            ["CVE", "NVD status", "Advisory"],
            [[_cve_link(r["cve_id"]), r["status"], r["advisory_id"]] for r in unanalyzed],
        ),
        "---",
        "",
        "_Scores come from the rubric in `src/vulnintel/rubric.toml`. Run `vulnintel show <CVE>` for the full breakdown._",
        "",
    ]
    return "\n".join(lines)
