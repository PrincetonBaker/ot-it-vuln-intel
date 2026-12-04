<div align="center">

# 🛡️ OT/IT Vulnerability Intelligence

**A web app that turns public vulnerability data into a prioritized, explainable triage queue for IT and OT.**

[![CI](https://github.com/PrincetonBaker/ot-it-vuln-intel/actions/workflows/ci.yml/badge.svg)](https://github.com/PrincetonBaker/ot-it-vuln-intel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Phase](https://img.shields.io/badge/phase-1%20of%205-orange)

[Live app](https://princetonbaker.github.io/ot-it-vuln-intel/) •
[Quick start](#-quick-start) •
[Sources](#-sources) •
[Scoring](#-how-scoring-works) •
[Deploy](#-deploy-to-github-pages) •
[Roadmap](#-roadmap)

</div>

---

Public vulnerability data is scattered, slow and sometimes wrong. NVD can lag weeks behind a vendor advisory. CISA and NVD can disagree on severity. FBI and NSA name the CVEs that nation-state actors are using, but only in prose. And most tools treat a PLC the same as a laptop.

VulnIntel pulls these sources into one database, records **where every value came from**, scores each CVE with a rubric you can read and change, and publishes a web app that shows **what to act on and where the public data looks wrong**. It refreshes itself every week on GitHub Pages, with no server to run.

<p align="center">
  <img src="docs/overview.png" alt="VulnIntel overview dashboard: stat tiles, priority by domain chart, top priorities, latest advisories and source health" width="100%">
  <br><sub>Overview dashboard. Screenshots use the test fixtures plus live CISA ICS data; CVEs marked SYNTHETIC FIXTURE are not real.</sub>
</p>

## 🖥️ The app

| | |
|---|---|
| **Overview** | Stat tiles, priority by domain (IT vs OT), top priorities, latest advisories, and the health of every data source |
| **Triage queue** | Search, filter by tier, domain, KEV, FBI/NSA mention or your triage status, sort any column, export CSV. Filters live in the URL, so a view can be shared as a link |
| **CVE detail** | The score broken down factor by factor, key facts, affected products and versions, advisories, and a provenance table showing which source said what |
| **Your triage** | Set a status (investigating, content built, not applicable) and keep notes on each CVE. Saved in your browser, exportable as JSON |
| **Advisories** | CISA ICS advisories, and CISA, FBI and NSA threat advisories, with links to every CVE they name |
| **Data quality** | CVSS disagreements between NVD and CISA, and OT CVEs that NVD hasn't analyzed yet |
| **Methodology** | The live rubric weights and tiers, so every number can be explained |

It's plain HTML, CSS and JavaScript reading static JSON: no framework, no build step, no backend. Dark and light themes, keyboard accessible, and it works on a phone.

<table>
  <tr>
    <td width="50%"><img src="docs/queue.png" alt="Triage queue with filters and sortable columns"></td>
    <td width="50%"><img src="docs/cve-detail.png" alt="CVE detail page with score breakdown and triage notes"></td>
  </tr>
  <tr>
    <td align="center"><sub>Triage queue</sub></td>
    <td align="center"><sub>CVE detail with score breakdown</sub></td>
  </tr>
</table>

## ✨ What it does

| | |
|---|---|
| 📥 **Collects** | NVD, CISA KEV, FIRST EPSS, CISA ICS advisories (CSAF), and CISA, FBI and NSA advisories |
| 🧩 **Normalizes** | One schema for CVEs, affected products, version ranges, exploitation and advisories |
| 🔎 **Traces** | A provenance table stores which source said what, and when |
| ⚖️ **Prioritizes** | An explainable 0 to 100 score. Every point is stored with the factor that earned it |
| 🏭 **Knows OT** | Recognizes ICS advisories and about 50 OT vendors, and weights the adjacent network (L2) attack vector |
| 🚩 **Flags bad data** | CVSS disagreements between NVD and CISA, and OT CVEs that NVD hasn't analyzed yet |
| 🖥️ **Shows** | A web app on GitHub Pages, rebuilt every week, plus a Markdown digest committed to the repo |

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph Sources
        NVD[NVD API 2.0]
        KEV[CISA KEV]
        EPSS[FIRST EPSS]
        CSAF[CISA ICS<br/>CSAF advisories]
        GOV[CISA AA / FBI IC3 / NSA<br/>advisories]
    end

    subgraph vulnintel
        C[Collectors<br/><i>fetch, parse, ingest</i>]
        DB[(SQLite<br/>+ provenance)]
        S[Scoring<br/><i>rubric.toml</i>]
        D[Digest]
        W[Site export]
    end

    NVD --> C
    KEV --> C
    EPSS --> C
    CSAF --> C
    GOV --> C
    C --> DB --> S --> DB
    DB --> D --> MD[digests/YYYY-MM-DD.md]
    DB --> W --> APP[Web app<br/>GitHub Pages]
```

## 🚀 Quick start

```bash
git clone https://github.com/PrincetonBaker/ot-it-vuln-intel.git
cd ot-it-vuln-intel
pip install -e ".[dev,pdf]"
```

```bash
vulnintel collect all --since 30d
vulnintel score
vulnintel site --out site
vulnintel serve
```

Then open http://127.0.0.1:8000.

> [!TIP]
> Get a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) and `export NVD_API_KEY=...`. It raises the NVD rate limit from 5 to 50 requests per 30 seconds.

### Commands

| Command | What it does |
|---|---|
| `vulnintel collect <source> --since 7d` | Pull one source: `nvd`, `kev`, `csaf`, `gov`, `epss`, or `all` |
| `vulnintel collect gov --feed fbi-ic3` | Pull only some of the government feeds |
| `vulnintel collect nvd --from-file page.json` | Ingest saved API responses, for offline work and tests |
| `vulnintel score [--rubric my.toml]` | Score every CVE |
| `vulnintel site --out site --days 30` | Export the web app (HTML plus JSON data) to a folder |
| `vulnintel serve --dir site` | Serve the exported app locally |
| `vulnintel digest --days 7 --out FILE` | Write the Markdown digest |
| `vulnintel show CVE-2026-80466` | Show everything known about one CVE, with provenance, as JSON |
| `vulnintel stats` | Show row counts and each source's last run |

The database defaults to `data/vulnintel.db`. Change it with `--db` or `$VULNINTEL_DB`.

## 📡 Sources

| Source | Collector | What it adds | Incremental by |
|---|---|---|---|
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | `nvd` | Descriptions, CVSS v4/v3.1/v3.0/v2, CWE, CPE version ranges | `lastModified` window |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `kev` | Confirmed exploitation, ransomware use, federal due dates | Full catalog (small) |
| [FIRST EPSS](https://www.first.org/epss/) | `epss` | Probability of exploitation in the next 30 days | CVEs already in the database |
| [CISA ICS advisories (CSAF)](https://github.com/cisagov/CSAF) | `csaf` | OT and medical advisories, vendor CVSS, affected models, remediation types | `changes.csv` timestamps |
| [CISA cybersecurity advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | `gov` / `cisa-aa` | Joint CISA, FBI and NSA (AA series) advisories and the CVEs they name | RSS `pubDate` |
| [FBI IC3 industry alerts](https://www.ic3.gov/Home/IndustryAlerts) | `gov` / `fbi-ic3` | FLASH, PIN and CSA alerts and the CVEs they name | New links only |
| [NSA advisories and guidance](https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/) | `gov` / `nsa` | NSA advisories (PDF) and the CVEs they name | New links only |

The government feeds are configured in [`src/vulnintel/feeds.toml`](src/vulnintel/feeds.toml). Each one is either an RSS or Atom feed, or a listing page plus a link pattern. Adding a new agency or partner (for example NCSC or ACSC) means adding a config block, not writing code. These sites change their layouts, so if a feed starts returning zero items, check its `url` and `link_pattern` first.

## ⚖️ How scoring works

Points add up to a maximum of 100. All weights live in [`src/vulnintel/rubric.toml`](src/vulnintel/rubric.toml).

| Factor | Points | Why it matters |
|---|---:|---|
| In CISA KEV | 30 | Confirmed exploitation in the wild |
| KEV ransomware use | +5 | Known use in ransomware campaigns |
| Named in an FBI, NSA or joint advisory | 10 | A tracked threat actor is using it |
| EPSS percentile | 0 to 20 | Likelihood of exploitation, scaled |
| Attack vector: network / adjacent | 10 / 5 | Adjacent matters in OT: fieldbus and L2 protocols |
| No privileges required | 8 | No credentials needed |
| No user interaction | 4 | Can be automated |
| CVSS base score | 0 to 10 | Severity, scaled |
| OT footprint | 15 | In a CISA ICS advisory, or affects a known OT vendor |
| Remote, unauthenticated | 5 | A scanner check is likely feasible, so it's worth building content for |

| Tier | Score | Meaning |
|---|---|---|
| 🔴 **P1** | 70 and up | Act now |
| 🟠 **P2** | 50 to 69 | This sprint |
| 🟡 **P3** | 30 to 49 | Backlog |
| ⚪ **P4** | below 30 | Monitor |

Every score is stored with its breakdown, so you can see exactly why a CVE ranked where it did:

```console
$ vulnintel show CVE-2026-11111 | jq .scores    # synthetic CVE from the test fixtures
{
  "score": 100.0,
  "tier": "P1",
  "is_ot": 1,
  "breakdown": { "kev": 30, "gov_advisory": 10, "epss": 18.6, "network": 10,
                 "no_privileges": 8, "no_user_interaction": 4, "cvss": 9.3,
                 "ot": 15, "remote_unauth_check": 5 }
}
```

## 🌐 Deploy to GitHub Pages

[`.github/workflows/update.yml`](.github/workflows/update.yml) collects every source, rescores, and deploys the app. It runs every Monday, whenever the app's code changes on `main`, and on demand from the Actions tab. The Monday run also commits a Markdown digest to `digests/`.

One-time setup:

1. In **Settings → Pages**, set **Source** to **GitHub Actions**.
2. Optional: in **Settings → Secrets and variables → Actions**, add `NVD_API_KEY`. It makes NVD collection about 10 times faster.
3. In **Actions → Update intelligence**, click **Run workflow**.

The app is then live at `https://<user>.github.io/ot-it-vuln-intel/`.

The database is kept between runs in the Actions cache, so history builds up week over week.

## 🗄️ Data model

```mermaid
erDiagram
    vulns ||--o{ products : "affects"
    vulns ||--o| kev : "exploited"
    vulns ||--o| epss : "likelihood"
    vulns ||--o| scores : "priority"
    vulns ||--o{ provenance : "sourced from"
    advisories ||--o{ advisory_cves : "names"
    vulns ||--o{ advisory_cves : "cited in"
```

| Table | Holds |
|---|---|
| `vulns` | One row per CVE from NVD: status, description, CVSS, attack vector, CWEs |
| `products` | Affected vendor, product and version range, from each source that names one |
| `kev`, `epss` | Exploitation data |
| `advisories`, `advisory_cves` | CISA ICS and government advisories, the CVEs they cite, and the CVSS each advisory gives |
| `provenance` | `(cve, field, source) → value, fetched_at` |
| `scores` | Score, tier, OT flag and the JSON breakdown |
| `runs` | One row per collector run, with status and errors |

## 📁 Project layout

```
src/vulnintel/
├── cli.py               # vulnintel command
├── db.py                # schema, provenance, run log
├── scoring.py           # rubric engine
├── digest.py            # Markdown report
├── site.py              # web app export (JSON data + app shell)
├── web/                 # the app: index.html, app.js, app.css
├── rubric.toml          # weights, tiers, OT vendor list
├── feeds.toml           # CISA, FBI and NSA advisory sources
└── collectors/
    ├── nvd.py
    ├── kev.py
    ├── epss.py
    ├── cisa_csaf.py
    └── gov_advisories.py
tests/                   # offline tests against fixtures
examples/                # sample digest
docs/                    # screenshots
```

## 🧪 Development

```bash
pip install -e ".[dev]"
pytest -q
```

Tests run offline against the files in [`tests/fixtures`](tests/fixtures). One is a real CISA CSAF advisory. The others are synthetic records in the real feed formats, and each one is labeled `SYNTHETIC FIXTURE`.

Each collector has the same four functions: `fetch()` does the network calls, `parse()` is pure and turns raw data into records, `ingest()` writes to the database, and `collect()` runs the other three and logs the run. To add a source, write those four functions.

## 🗺️ Roadmap

This repo is Phase 1 of a 12-week vulnerability research plan.

- [x] **Phase 1: Intake and triage.** Collectors, schema, provenance, scoring, digest, web app
- [ ] Vendor PSIRT collectors (Siemens ProductCERT CSAF, Schneider, Rockwell)
- [ ] **Phase 2: Curation.** Enriched advisory template and 10 advisories that check vendor and NVD claims
- [ ] **Phase 3: Content.** Nuclei and NSE checks, OT protocol fingerprints (Modbus, S7comm, EtherNet/IP, BACnet), and Suricata, Zeek and Sigma detections
- [ ] **Phase 4: Research.** Patch-diff root cause analyses and fuzzing an open-source OT stack
- [ ] **Phase 5: Process.** Content standards, analyst playbook, mentoring material

## ⚠️ Responsible use

This project only reads public data. Anything it later grows to send to devices (checks, fingerprints) is for **lab environments and systems you're authorized to test**. Do not point active probes at production ICS. Report new findings through coordinated disclosure.

## 📄 License

[MIT](LICENSE). Data from NVD, CISA, FIRST, FBI and NSA is subject to each source's terms. NVD asks for this notice: *This product uses the NVD API but is not endorsed or certified by the NVD.*
