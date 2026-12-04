import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from vulnintel import db
from vulnintel.collectors import cisa_csaf, epss, gov_advisories, kev, nvd

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def load(name: str):
    path = FIXTURES / name
    return json.loads(path.read_text()) if path.suffix == ".json" else path.read_text()


@pytest.fixture
def conn(tmp_path):
    return db.connect(tmp_path / "test.db")


@pytest.fixture
def loaded(conn):
    """A database with every fixture source ingested."""
    since = datetime(2026, 11, 1, tzinfo=timezone.utc)
    nvd.collect(conn, since, pages=[load("nvd_page.json")])
    kev.collect(conn, catalog=load("kev.json"))
    cisa_csaf.collect(conn, since, advisories=[load("csaf_icsa-26-335-01.json")])
    feed = next(f for f in gov_advisories.load_feeds() if f["id"] == "cisa-aa")
    items = gov_advisories.parse_rss(load("cisa_aa_feed.xml"))
    gov_advisories.ingest(
        conn,
        [gov_advisories.build_record(feed, i["url"], i["title"], i["published"], i["summary"]) for i in items[:1]],
    )
    epss.collect(conn, pages=[load("epss.json")])
    return conn
