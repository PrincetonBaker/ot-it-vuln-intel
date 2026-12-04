import json
from datetime import datetime, timezone

from vulnintel import scoring, site
from vulnintel.collectors import cisa_csaf, kev

from .conftest import load


def test_export_writes_app_and_data(loaded, tmp_path):
    scoring.score_all(loaded)
    out = tmp_path / "site"
    counts = site.export(loaded, out, days=3650)
    for name in ("index.html", "app.js", "app.css", "favicon.svg", ".nojekyll"):
        assert (out / name).exists()
    summary = json.loads((out / "data" / "summary.json").read_text())
    cves = json.loads((out / "data" / "cves.json").read_text())
    assert summary["counts"]["active"] == counts["active"] == len([c for c in cves if c["active"]])
    assert cves[0]["score"] >= cves[-1]["score"]
    top = next(c for c in cves if c["id"] == "CVE-2026-11111")
    assert top["tier"] == "P1" and top["domain"] == "OT" and top["kev"] and top["gov"] == ["CISA", "FBI", "NSA"]
    detail = json.loads((out / "data" / "cve" / "CVE-2026-11111.json").read_text())
    assert {p["source"] for p in detail["provenance"]} >= {"nvd", "cisa-kev", "cisa-aa"}
    quality = json.loads((out / "data" / "quality.json").read_text())
    assert any(r["cve_id"] == "CVE-2026-80466" for r in quality["disagreements"])
    advisories = json.loads((out / "data" / "advisories.json").read_text())
    assert {a["kind"] for a in advisories} == {"ics", "gov"}


def test_reingest_does_not_duplicate_products(conn):
    since = datetime(2026, 11, 1, tzinfo=timezone.utc)
    for _ in range(2):
        cisa_csaf.collect(conn, since, advisories=[load("csaf_icsa-26-335-01.json")])
        kev.collect(conn, catalog=load("kev.json"))
    rows = conn.execute("SELECT COUNT(*), COUNT(DISTINCT cve_id||source||vendor||product||IFNULL(version_spec,'')) FROM products").fetchone()
    assert rows[0] == rows[1]


def test_connect_dedupes_old_databases(tmp_path):
    from vulnintel import db

    path = tmp_path / "old.db"
    conn = db.connect(path)
    conn.execute("DROP INDEX uq_products")
    for _ in range(3):
        conn.execute("INSERT INTO products VALUES ('CVE-1', 'cisa-kev', 'Acme', 'Widget', NULL, NULL)")
    conn.commit()
    conn.close()
    conn = db.connect(path)
    assert conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 1
