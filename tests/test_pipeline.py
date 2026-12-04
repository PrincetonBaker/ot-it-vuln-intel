import json

from vulnintel import cli, digest, scoring

from .conftest import FIXTURES, NOW


def scores(conn):
    scoring.score_all(conn)
    return {r["cve_id"]: r for r in conn.execute("SELECT * FROM scores")}


def test_ranking_is_sensible(loaded):
    s = scores(loaded)
    # exploited, OT, remote unauthenticated, in a FBI/NSA advisory: top of the list
    assert s["CVE-2026-11111"]["tier"] == "P1"
    assert s["CVE-2026-11111"]["is_ot"] == 1
    assert s["CVE-2021-44228"]["tier"] == "P1"
    # local, low EPSS, IT: bottom
    assert s["CVE-2026-22222"]["tier"] == "P4"
    assert s["CVE-2026-11111"]["score"] > s["CVE-2026-80466"]["score"] > s["CVE-2026-22222"]["score"]


def test_breakdown_explains_score(loaded):
    s = scores(loaded)
    b = json.loads(s["CVE-2026-11111"]["breakdown"])
    assert {"kev", "gov_advisory", "ot", "remote_unauth_check"} <= set(b)
    assert s["CVE-2026-11111"]["score"] == min(100, round(sum(b.values()), 1))


def test_ot_vendor_match_is_whole_word():
    rubric = scoring.load_rubric()
    vendors = rubric["ot"]["vendors"]
    assert scoring._is_ot(["schneider-electric"], False, vendors)
    assert scoring._is_ot(["ABB"], False, vendors)
    assert not scoring._is_ot(["rabbitmq"], False, vendors)


def test_csaf_only_cve_gets_vector_from_advisory(loaded):
    # CVE-2026-88850 is only in the CISA advisory, not in the NVD fixture
    s = scores(loaded)
    b = json.loads(s["CVE-2026-88850"]["breakdown"])
    assert b["ot"] == 15 and "network" in b


def test_digest_sections_and_flags(loaded):
    scoring.score_all(loaded)
    text = digest.build(loaded, days=7, now=NOW)
    for heading in ("## Top priorities", "## New in CISA KEV", "## OT: CISA ICS advisories",
                    "## FBI, NSA and joint advisories", "## Data quality flags"):
        assert heading in text
    assert "ICSA-26-335-01" in text
    assert "CISA, FBI, NSA" in text
    # NVD says 7.2, CISA says 8.8 for the WAGO CVE
    assert "| [CVE-2026-80466](https://nvd.nist.gov/vuln/detail/CVE-2026-80466) | 7.2 | 8.8 |" in text
    # old KEV entry is outside the window
    kev_section = text.split("## New in CISA KEV")[1].split("##")[0]
    assert "CVE-2021-44228" not in kev_section and "CVE-2026-11111" in kev_section


def test_cli_end_to_end(tmp_path, capsys):
    dbp = str(tmp_path / "cli.db")
    assert cli.main(["--db", dbp, "collect", "nvd", "--since", "30d", "--from-file", str(FIXTURES / "nvd_page.json")]) == 0
    assert cli.main(["--db", dbp, "collect", "kev", "--from-file", str(FIXTURES / "kev.json")]) == 0
    assert cli.main(["--db", dbp, "collect", "csaf", "--from-file", str(FIXTURES / "csaf_icsa-26-335-01.json")]) == 0
    assert cli.main(["--db", dbp, "collect", "epss", "--from-file", str(FIXTURES / "epss.json")]) == 0
    assert cli.main(["--db", dbp, "score"]) == 0
    out = tmp_path / "digest.md"
    assert cli.main(["--db", dbp, "digest", "--out", str(out)]) == 0
    assert out.read_text().startswith("# Vulnerability Intelligence Digest")
    capsys.readouterr()
    assert cli.main(["--db", dbp, "show", "CVE-2026-80466"]) == 0
    shown = json.loads(capsys.readouterr().out)
    sources = {p["source"] for p in shown["provenance"] if p["field"] == "cvss_score"}
    assert sources == {"nvd", "cisa-csaf"}
    assert cli.main(["--db", dbp, "show", "CVE-1999-0001"]) == 1


def test_parse_since():
    assert (cli.parse_since("2026-11-01")).year == 2026
    assert cli.parse_since("48h") < cli.parse_since("1h")
