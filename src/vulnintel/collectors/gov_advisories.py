"""Government advisory collector: CISA joint advisories, FBI IC3 alerts, NSA advisories.

These sources publish prose (HTML pages, RSS items, PDFs), not CVE records. For each advisory
we keep its title, date, URL and the agencies that published it, then extract every CVE ID
mentioned. Sources are configured in feeds.toml.
"""

from __future__ import annotations

import html
import io
import re
import sqlite3
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from importlib import resources
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import urljoin

from .. import db
from ..http import RateLimiter, session

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
TAG_RE = re.compile(r"<[^>]+>")
HREF_RE = re.compile(r"""href=["']([^"']+)["']""", re.IGNORECASE)

# Agencies we tag when they appear as authors or co-sealers in the advisory text.
AGENCY_PATTERNS = {
    "CISA": r"\bCISA\b|Cybersecurity and Infrastructure Security Agency",
    "FBI": r"\bFBI\b|Federal Bureau of Investigation",
    "NSA": r"\bNSA\b|National Security Agency",
    "DOE": r"Department of Energy|\bDOE\b",
    "EPA": r"Environmental Protection Agency|\bEPA\b",
    "DC3": r"\bDC3\b|Department of Defense Cyber Crime Center",
}

ATOM = "{http://www.w3.org/2005/Atom}"


def load_feeds(path: str | Path | None = None) -> list[dict]:
    if path:
        data = Path(path).read_bytes()
    else:
        data = resources.files("vulnintel").joinpath("feeds.toml").read_bytes()
    return tomllib.loads(data.decode())["feed"]


# ---------------------------------------------------------------- text helpers


def html_to_text(markup: str) -> str:
    markup = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", markup)
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", markup))).strip()


def pdf_to_text(data: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:  # optional dependency
        return ""
    reader = PdfReader(io.BytesIO(data))
    return " ".join(page.extract_text() or "" for page in reader.pages)


def extract_cves(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})


def detect_agencies(text: str, defaults: Iterable[str] = ()) -> list[str]:
    found = set(defaults)
    for agency, pattern in AGENCY_PATTERNS.items():
        if re.search(pattern, text or ""):
            found.add(agency)
    return sorted(found)


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip()
    try:
        dt = parsedate_to_datetime(value)  # RFC 822, used by RSS
    except (TypeError, ValueError):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))  # ISO 8601, used by Atom
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- feed parsing


def parse_rss(xml_text: str) -> list[dict]:
    """Return [{title, url, published, summary}] from an RSS 2.0 or Atom document."""
    root = ET.fromstring(xml_text)
    items = []
    for item in root.iter("item"):
        items.append(
            {
                "title": (item.findtext("title") or "").strip(),
                "url": (item.findtext("link") or "").strip(),
                "published": _parse_date(item.findtext("pubDate")),
                "summary": html_to_text(item.findtext("description") or ""),
            }
        )
    for entry in root.iter(f"{ATOM}entry"):
        link = entry.find(f"{ATOM}link")
        items.append(
            {
                "title": (entry.findtext(f"{ATOM}title") or "").strip(),
                "url": link.get("href", "") if link is not None else "",
                "published": _parse_date(entry.findtext(f"{ATOM}updated") or entry.findtext(f"{ATOM}published")),
                "summary": html_to_text(entry.findtext(f"{ATOM}summary") or entry.findtext(f"{ATOM}content") or ""),
            }
        )
    return items


def parse_index(markup: str, base_url: str, link_pattern: str) -> list[str]:
    """Return absolute advisory URLs from a listing page, in page order, without duplicates."""
    pattern = re.compile(link_pattern)
    seen, links = set(), []
    for href in HREF_RE.findall(markup):
        href = html.unescape(href)
        if pattern.search(href):
            url = urljoin(base_url, href)
            if url not in seen:
                seen.add(url)
                links.append(url)
    return links


def build_record(feed: dict, url: str, title: str, published: datetime | None, body: str) -> dict:
    match = re.search(r"\bAA\d{2}-\d{3}[A-Z]?\b", f"{title} {body[:2000]}")
    advisory_id = match.group(0) if match and feed["id"] == "cisa-aa" else f"{feed['id']}:{url}"
    return {
        "advisory_id": advisory_id,
        "source": feed["id"],
        "title": title or url.rsplit("/", 1)[-1],
        "published": published.strftime("%Y-%m-%dT%H:%M:%SZ") if published else None,
        "url": url,
        "agencies": detect_agencies(f"{title} {body[:5000]}", feed.get("default_agencies", [])),
        "cves": extract_cves(f"{title} {body}"),
    }


# ---------------------------------------------------------------- fetching


def _fetch_body(http, url: str) -> str:
    resp = http.get(url, timeout=60)
    resp.raise_for_status()
    if url.lower().endswith(".pdf") or "pdf" in resp.headers.get("Content-Type", ""):
        return pdf_to_text(resp.content)
    return html_to_text(resp.text)


def fetch(feed: dict, since: datetime, known_urls: set[str]) -> Iterator[dict]:
    http = session()
    limiter = RateLimiter(1.0)
    resp = http.get(feed["url"], timeout=60)
    resp.raise_for_status()

    if feed["kind"] == "rss":
        title_filter = re.compile(feed["title_filter"]) if feed.get("title_filter") else None
        for item in parse_rss(resp.text):
            if item["published"] and item["published"] < since:
                continue
            if title_filter and not title_filter.search(item["title"]):
                continue
            if item["url"] in known_urls:
                continue
            body = item["summary"]
            if item["url"]:
                limiter.wait()
                body = f"{body} {_fetch_body(http, item['url'])}"
            yield build_record(feed, item["url"], item["title"], item["published"], body)

    elif feed["kind"] == "html_index":
        links = parse_index(resp.text, feed["url"], feed["link_pattern"])
        for url in links[: feed.get("max_items", 25)]:
            if url in known_urls:
                continue
            limiter.wait()
            body = _fetch_body(http, url)
            title = body[:140].strip() or url
            yield build_record(feed, url, title, None, body)
    else:
        raise ValueError(f"unknown feed kind {feed['kind']!r} for {feed['id']}")


# ---------------------------------------------------------------- storage


def ingest(conn: sqlite3.Connection, records: Iterable[dict]) -> int:
    now = db.utcnow()
    count = 0
    for r in records:
        conn.execute(
            """INSERT INTO advisories
               (advisory_id, source, title, vendor, published, updated, url, agencies, first_seen)
               VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?)
               ON CONFLICT(advisory_id) DO UPDATE SET
                 title=excluded.title, published=excluded.published, updated=excluded.updated,
                 url=excluded.url, agencies=excluded.agencies""",
            (r["advisory_id"], r["source"], r["title"], r["published"], r["published"], r["url"],
             ",".join(r["agencies"]), now),
        )
        for cve in r["cves"]:
            conn.execute(
                "INSERT OR IGNORE INTO advisory_cves (advisory_id, cve_id) VALUES (?, ?)",
                (r["advisory_id"], cve),
            )
            db.record_provenance(conn, cve, f"gov_advisory:{r['advisory_id']}", r["source"], ",".join(r["agencies"]), now)
        count += 1
    conn.commit()
    return count


def collect(
    conn: sqlite3.Connection,
    since: datetime,
    feeds: list[dict] | None = None,
    only: Iterable[str] | None = None,
) -> dict[str, int]:
    """Collect every configured feed. A failing feed is logged and does not stop the others."""
    results: dict[str, int] = {}
    known = {row[0] for row in conn.execute("SELECT url FROM advisories WHERE url IS NOT NULL")}
    for feed in feeds or load_feeds():
        if only and feed["id"] not in only:
            continue
        run = db.start_run(conn, feed["id"])
        try:
            results[feed["id"]] = ingest(conn, fetch(feed, since, known))
            db.finish_run(conn, run, results[feed["id"]])
        except Exception as exc:  # noqa: BLE001  keep going; report per feed
            db.finish_run(conn, run, 0, f"error: {exc}")
            results[feed["id"]] = -1
    return results
