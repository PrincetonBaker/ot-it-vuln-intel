from vulnintel.collectors import cisa_csaf, epss, gov_advisories, kev, nvd

from .conftest import load


def test_nvd_parse_picks_english_and_primary_metric():
    records = {r["cve_id"]: r for r in nvd.parse(load("nvd_page.json"))}
    log4j = records["CVE-2021-44228"]
    assert log4j["description"].startswith("Apache Log4j2")
    assert log4j["cvss_score"] == 10.0
    assert log4j["attack_vector"] == "NETWORK"
    assert log4j["cwes"] == ["CWE-502"]
    # only vulnerable CPEs, with the version range rendered
    assert log4j["products"] == [("apache", "log4j", ">=2.0.1,<2.12.2", "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*")]


def test_nvd_parse_prefers_cvss_v4_and_exact_version():
    r = next(r for r in nvd.parse(load("nvd_page.json")) if r["cve_id"] == "CVE-2026-11111")
    assert r["cvss_version"] == "4.0"
    assert r["cvss_score"] == 9.3
    assert r["products"][0][:3] == ("siemens", "simatic_s7-1500_cpu_firmware", "=3.1.0")


def test_nvd_v2_authentication_maps_to_privileges():
    page = {"vulnerabilities": [{"cve": {"id": "CVE-2010-0001", "metrics": {"cvssMetricV2": [
        {"type": "Primary", "baseSeverity": "HIGH",
         "cvssData": {"version": "2.0", "baseScore": 7.5, "accessVector": "NETWORK", "authentication": "NONE"}}]}}}]}
    r = next(nvd.parse(page))
    assert (r["attack_vector"], r["privileges_required"], r["severity"]) == ("NETWORK", "NONE", "HIGH")


def test_kev_parse_ransomware_flag():
    records = {r["cve_id"]: r for r in kev.parse(load("kev.json"))}
    assert records["CVE-2021-44228"]["ransomware"] == 1
    assert records["CVE-2026-11111"]["ransomware"] == 0


def test_epss_parse_floats():
    r = next(epss.parse(load("epss.json")))
    assert r == {"cve_id": "CVE-2021-44228", "score": 0.944, "percentile": 0.9999, "score_date": "2026-12-03"}


def test_csaf_parse_real_advisory():
    a = cisa_csaf.parse(load("csaf_icsa-26-335-01.json"))
    assert a["advisory_id"] == "ICSA-26-335-01"
    assert a["vendor"] == "WAGO"
    cves = {v["cve_id"]: v for v in a["vulns"]}
    assert cves["CVE-2026-80466"]["cvss_score"] == 8.8
    assert cves["CVE-2026-80466"]["cwe"] == "CWE-78"
    assert "vendor_fix" in cves["CVE-2026-80466"]["remediations"]
    assert any("CC100" in name for _, name, _ in cves["CVE-2026-80466"]["products"])


def test_gov_rss_parse_and_extract():
    items = gov_advisories.parse_rss(load("cisa_aa_feed.xml"))
    assert len(items) == 3
    feed = next(f for f in gov_advisories.load_feeds() if f["id"] == "cisa-aa")
    rec = gov_advisories.build_record(feed, items[0]["url"], items[0]["title"], items[0]["published"], items[0]["summary"])
    assert rec["advisory_id"] == "AA26-330A"
    assert rec["cves"] == ["CVE-2021-44228", "CVE-2026-11111"]  # lowercase id normalized
    assert rec["agencies"] == ["CISA", "FBI", "NSA"]
    assert rec["published"] == "2026-12-01T12:00:00Z"


def test_gov_atom_parse():
    items = gov_advisories.parse_rss(load("atom_feed.xml"))
    assert items[0]["url"] == "https://example.org/a1"
    assert gov_advisories.extract_cves(items[0]["summary"]) == ["CVE-2026-22222"]


def test_gov_html_index_links():
    links = gov_advisories.parse_index(load("ic3_index.html"), "https://www.ic3.gov/Home/IndustryAlerts", r"/CSA/\d{4}/[A-Za-z0-9_-]+(?:\.pdf)?")
    assert links == ["https://www.ic3.gov/CSA/2026/261120.pdf", "https://www.ic3.gov/CSA/2026/261101"]


def test_feeds_config_has_fbi_and_nsa():
    ids = {f["id"] for f in gov_advisories.load_feeds()}
    assert {"cisa-aa", "fbi-ic3", "nsa"} <= ids


def test_agency_detection_ignores_substrings():
    assert gov_advisories.detect_agencies("FINSAT and DOEX corp") == []
