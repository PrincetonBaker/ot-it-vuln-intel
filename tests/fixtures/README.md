# Test fixtures

Tests run offline against these files.

| File | Origin |
|---|---|
| `csaf_icsa-26-335-01.json` | Real CISA CSAF advisory ICSA-26-335-01 (WAGO), copied from [cisagov/CSAF](https://github.com/cisagov/CSAF). US government work, public domain. |
| `nvd_page.json` | NVD API 2.0 response shape. CVE-2021-44228 is real but trimmed. The other records, and the NVD view of CVE-2026-80466, are **synthetic** and made up to exercise the parser (CVSS v4, v2 fallbacks, a deliberate NVD vs CISA score disagreement). |
| `kev.json`, `epss.json` | Real feed shapes. Entries other than CVE-2021-44228 are **synthetic**. |
| `cisa_aa_feed.xml`, `atom_feed.xml`, `ic3_index.html` | **Synthetic** feeds and listing pages in the real formats. |

Anything marked `SYNTHETIC FIXTURE` describes a vulnerability that does not exist. Do not cite it.
