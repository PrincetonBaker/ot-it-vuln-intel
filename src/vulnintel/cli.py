"""Command-line interface: vulnintel collect | score | digest | site | serve | show | stats."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import db, digest, scoring, site
from .collectors import cisa_csaf, epss, gov_advisories, kev, nvd

DEFAULT_DB = os.environ.get("VULNINTEL_DB", "data/vulnintel.db")
SOURCES = ("nvd", "kev", "csaf", "gov", "epss")  # epss last: it scores CVEs the others found


def parse_since(value: str) -> datetime:
    """Accept '7d', '12h' or an ISO date."""
    m = re.fullmatch(r"(\d+)([dh])", value.strip())
    now = datetime.now(timezone.utc)
    if m:
        n = int(m.group(1))
        return now - (timedelta(days=n) if m.group(2) == "d" else timedelta(hours=n))
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _load_files(paths: list[str]) -> list[dict]:
    return [json.loads(Path(p).read_text()) for p in paths]


def cmd_collect(args) -> int:
    conn = db.connect(args.db)
    since = parse_since(args.since)
    sources = SOURCES if args.source == "all" else (args.source,)
    files = _load_files(args.from_file) if args.from_file else None
    if files and len(sources) > 1:
        sys.exit("--from-file works with one source at a time")

    status = 0
    for source in sources:
        try:
            if source == "nvd":
                n = nvd.collect(conn, since, pages=files)
            elif source == "kev":
                n = kev.collect(conn, catalog=files[0] if files else None)
            elif source == "epss":
                n = epss.collect(conn, pages=files)
            elif source == "csaf":
                n = cisa_csaf.collect(conn, since, advisories=files)
            elif source == "gov":
                feeds = gov_advisories.load_feeds(args.feeds)
                results = gov_advisories.collect(conn, since, feeds, only=args.feed or None)
                for feed_id, count in results.items():
                    print(f"  gov/{feed_id:<10} {'failed (see runs table)' if count < 0 else f'{count} advisories'}")
                    status |= count < 0
                n = sum(c for c in results.values() if c > 0)
            print(f"{source:<5} {n} records")
        except Exception as exc:  # noqa: BLE001
            print(f"{source:<5} failed: {exc}", file=sys.stderr)
            status = 1
    return status


def cmd_score(args) -> int:
    conn = db.connect(args.db)
    n = scoring.score_all(conn, scoring.load_rubric(args.rubric))
    tiers = dict(conn.execute("SELECT tier, COUNT(*) FROM scores GROUP BY tier").fetchall())
    print(f"scored {n} CVEs: " + ", ".join(f"{t} {tiers.get(t, 0)}" for t in ("P1", "P2", "P3", "P4")))
    return 0


def cmd_digest(args) -> int:
    conn = db.connect(args.db)
    text = digest.build(conn, days=args.days, top=args.top)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        print(f"wrote {out}")
    else:
        print(text)
    return 0


def cmd_site(args) -> int:
    conn = db.connect(args.db)
    counts = site.export(conn, args.out, days=args.days, rubric=scoring.load_rubric(args.rubric))
    print(f"wrote web app to {args.out}: {counts['active']} active CVEs, {counts['p1']} P1, {counts['p2']} P2")
    return 0


def cmd_serve(args) -> int:
    import functools
    import http.server

    directory = Path(args.dir)
    if not (directory / "index.html").exists():
        sys.exit(f"{directory} has no web app yet. Run: vulnintel site --out {directory}")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    with http.server.ThreadingHTTPServer((args.host, args.port), handler) as server:
        print(f"serving {directory} at http://{args.host}:{args.port}  (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def cmd_show(args) -> int:
    conn = db.connect(args.db)
    cve = args.cve.upper()
    report: dict = {"cve": cve}
    for table in ("vulns", "kev", "epss", "scores"):
        row = conn.execute(f"SELECT * FROM {table} WHERE cve_id = ?", (cve,)).fetchone()
        if row:
            report[table] = {k: row[k] for k in row.keys() if k != "cve_id"}
    for key in ("cwes",):
        if "vulns" in report and report["vulns"].get(key):
            report["vulns"][key] = json.loads(report["vulns"][key])
    if "scores" in report:
        report["scores"]["breakdown"] = json.loads(report["scores"]["breakdown"])
    report["products"] = [dict(r) for r in conn.execute(
        "SELECT source, vendor, product, version_spec, cpe FROM products WHERE cve_id = ?", (cve,))]
    report["advisories"] = [dict(r) for r in conn.execute(
        """SELECT a.advisory_id, a.source, a.title, a.agencies, a.url, ac.cvss_score
           FROM advisory_cves ac JOIN advisories a USING (advisory_id) WHERE ac.cve_id = ?""", (cve,))]
    report["provenance"] = [dict(r) for r in conn.execute(
        "SELECT field, source, value, fetched_at FROM provenance WHERE cve_id = ? ORDER BY field, source", (cve,))]
    if len(report) == 4 and not report["products"] and not report["advisories"]:
        print(f"{cve} is not in the database", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


def cmd_stats(args) -> int:
    conn = db.connect(args.db)
    for table in ("vulns", "kev", "epss", "advisories", "advisory_cves", "products", "scores"):
        print(f"{table:<14} {conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]:>8}")
    print("\nlast runs:")
    for r in conn.execute(
        "SELECT source, started, records, status FROM runs WHERE id IN (SELECT MAX(id) FROM runs GROUP BY source)"
    ):
        print(f"  {r['source']:<12} {r['started']}  {r['records'] or 0:>6}  {r['status']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnintel", description=__doc__)
    p.add_argument("--db", default=DEFAULT_DB, help=f"SQLite path (default {DEFAULT_DB}, or $VULNINTEL_DB)")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="pull data from one source or all of them")
    c.add_argument("source", choices=(*SOURCES, "all"))
    c.add_argument("--since", default="7d", help="lookback for incremental sources: 7d, 48h or an ISO date")
    c.add_argument("--from-file", nargs="+", metavar="JSON", help="ingest saved API responses instead of fetching")
    c.add_argument("--feeds", help="alternate feeds.toml for the gov source")
    c.add_argument("--feed", action="append", help="only this gov feed id (repeatable): cisa-aa, fbi-ic3, nsa")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("score", help="apply the prioritization rubric to every CVE")
    s.add_argument("--rubric", help="alternate rubric.toml")
    s.set_defaults(func=cmd_score)

    d = sub.add_parser("digest", help="write the Markdown digest")
    d.add_argument("--days", type=int, default=7)
    d.add_argument("--top", type=int, default=25)
    d.add_argument("--out", help="file to write; prints to stdout if omitted")
    d.set_defaults(func=cmd_digest)

    w = sub.add_parser("site", help="export the web app (HTML + JSON) to a folder")
    w.add_argument("--out", default="site", help="output folder (default site)")
    w.add_argument("--days", type=int, default=30, help="activity window shown in the app (default 30)")
    w.add_argument("--rubric", help="alternate rubric.toml")
    w.set_defaults(func=cmd_site)

    sv = sub.add_parser("serve", help="serve the exported web app locally")
    sv.add_argument("--dir", default="site")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(func=cmd_serve)

    sh = sub.add_parser("show", help="everything known about one CVE, with provenance")
    sh.add_argument("cve")
    sh.set_defaults(func=cmd_show)

    st = sub.add_parser("stats", help="row counts and last run per source")
    st.set_defaults(func=cmd_stats)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
