"""Explainable prioritization: every point a CVE earns is stored with the factor that earned it."""

from __future__ import annotations

import json
import re
import sqlite3
import tomllib
from importlib import resources
from pathlib import Path

from . import db

GOV_SOURCES = ("cisa-aa", "fbi-ic3", "nsa")


def load_rubric(path: str | Path | None = None) -> dict:
    if path:
        return tomllib.loads(Path(path).read_text())
    return tomllib.loads(resources.files("vulnintel").joinpath("rubric.toml").read_text())


def _is_ot(vendors: list[str], in_ics_advisory: bool, ot_vendors: list[str]) -> bool:
    if in_ics_advisory:
        return True
    for vendor in vendors:
        v = (vendor or "").lower().replace("_", " ").replace("-", " ")
        # whole-word match, so "abb" matches "ABB Ltd" but not "rabbitmq"
        if any(re.search(rf"(?<![a-z0-9]){re.escape(ot)}(?![a-z0-9])", v) for ot in ot_vendors):
            return True
    return False


def score_one(facts: dict, rubric: dict) -> tuple[float, dict, bool]:
    """Return (score, breakdown, is_ot) for one CVE's collected facts."""
    ex, reach, imp = rubric["exploitation"], rubric["reachability"], rubric["impact"]
    breakdown: dict[str, float] = {}

    if facts["kev"]:
        breakdown["kev"] = ex["kev"]
        if facts["kev_ransomware"]:
            breakdown["kev_ransomware"] = ex["kev_ransomware"]
    if facts["gov_agencies"]:
        breakdown["gov_advisory"] = ex["gov_advisory"]
    if facts["epss_percentile"] is not None:
        breakdown["epss"] = round(ex["epss_max"] * facts["epss_percentile"], 1)

    av = (facts["attack_vector"] or "").upper()
    pr = (facts["privileges_required"] or "").upper()
    ui = (facts["user_interaction"] or "").upper()
    if av == "NETWORK":
        breakdown["network"] = reach["network"]
    elif av in ("ADJACENT_NETWORK", "ADJACENT"):
        breakdown["adjacent"] = reach["adjacent"]
    if pr == "NONE":
        breakdown["no_privileges"] = reach["no_privileges"]
    if ui == "NONE":
        breakdown["no_user_interaction"] = reach["no_user_interaction"]

    if facts["cvss_score"] is not None:
        breakdown["cvss"] = round(imp["cvss_max"] * facts["cvss_score"] / 10, 1)

    is_ot = _is_ot(facts["vendors"], facts["in_ics_advisory"], rubric["ot"]["vendors"])
    if is_ot:
        breakdown["ot"] = rubric["footprint"]["ot"]

    if av == "NETWORK" and pr == "NONE":
        breakdown["remote_unauth_check"] = rubric["detectability"]["remote_unauth_check"]

    return min(100.0, round(sum(breakdown.values()), 1)), breakdown, is_ot


def tier_for(score: float, tiers: dict) -> str:
    for name in sorted(tiers, key=lambda t: tiers[t], reverse=True):
        if score >= tiers[name]:
            return name
    return "P4"


def _parse_vector(vector: str | None) -> dict:
    """Read AV/PR/UI out of a CVSS v3 or v4 vector, for CVEs only seen in advisories."""
    names = {
        "AV": {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"},
        "PR": {"N": "NONE", "L": "LOW", "H": "HIGH"},
        "UI": {"N": "NONE", "R": "REQUIRED", "P": "PASSIVE", "A": "ACTIVE"},
    }
    out = {}
    for part in (vector or "").split("/"):
        key, _, val = part.partition(":")
        if key in names and val in names[key]:
            out[key] = names[key][val]
    return out


def gather_facts(conn: sqlite3.Connection) -> dict[str, dict]:
    """Join everything we know about each CVE across all sources."""
    facts: dict[str, dict] = {}

    def blank(cve: str) -> dict:
        return facts.setdefault(
            cve,
            {
                "kev": False, "kev_ransomware": False, "gov_agencies": set(),
                "epss_percentile": None, "attack_vector": None, "privileges_required": None,
                "user_interaction": None, "cvss_score": None, "vendors": [], "in_ics_advisory": False,
            },
        )

    for r in conn.execute("SELECT * FROM vulns"):
        f = blank(r["cve_id"])
        f.update(
            attack_vector=r["attack_vector"], privileges_required=r["privileges_required"],
            user_interaction=r["user_interaction"], cvss_score=r["cvss_score"],
        )
    for r in conn.execute("SELECT cve_id, ransomware FROM kev"):
        f = blank(r["cve_id"])
        f["kev"], f["kev_ransomware"] = True, bool(r["ransomware"])
    for r in conn.execute("SELECT cve_id, percentile FROM epss"):
        blank(r["cve_id"])["epss_percentile"] = r["percentile"]
    for r in conn.execute("SELECT DISTINCT cve_id, vendor FROM products WHERE vendor IS NOT NULL"):
        blank(r["cve_id"])["vendors"].append(r["vendor"])
    for r in conn.execute(
        """SELECT ac.cve_id, ac.cvss_score, ac.cvss_vector, a.source, a.agencies
           FROM advisory_cves ac JOIN advisories a USING (advisory_id)"""
    ):
        f = blank(r["cve_id"])
        if r["source"] == "cisa-csaf":
            f["in_ics_advisory"] = True
            if f["cvss_score"] is None and r["cvss_score"] is not None:  # NVD has not scored it yet
                v = _parse_vector(r["cvss_vector"])
                f.update(
                    cvss_score=r["cvss_score"], attack_vector=v.get("AV"),
                    privileges_required=v.get("PR"), user_interaction=v.get("UI"),
                )
        if r["source"] in GOV_SOURCES and r["agencies"]:
            f["gov_agencies"].update(a for a in r["agencies"].split(",") if a)
    return facts


def score_all(conn: sqlite3.Connection, rubric: dict | None = None) -> int:
    rubric = rubric or load_rubric()
    now = db.utcnow()
    facts = gather_facts(conn)
    conn.execute("DELETE FROM scores")
    for cve, f in facts.items():
        score, breakdown, is_ot = score_one(f, rubric)
        conn.execute(
            "INSERT INTO scores VALUES (?, ?, ?, ?, ?, ?)",
            (cve, score, tier_for(score, rubric["tiers"]), int(is_ot), json.dumps(breakdown), now),
        )
    conn.commit()
    return len(facts)
