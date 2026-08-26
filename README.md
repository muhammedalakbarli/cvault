# Cvault

Build curated collections of CVEs from the command line. Search the public NVD
database, save vulnerabilities into named collections, and export them to Markdown.

A study and reference tool for people learning security: track the CVEs you've read
about, group them by theme, and keep your own searchable vulnerability notebook.

```bash
python3 cvault.py add CVE-2021-44228 CVE-2014-6271 CVE-2014-0160 -k classics
python3 cvault.py view classics
python3 cvault.py export classics --fayl classics.md
```

```
╭──────────────── Kolleksiya statistikası ─────────────────╮
│     Kolleksiya   classics                                │
│       Cəmi CVE   3                                        │
│ Ciddiliyə görə   Critical: 2   High: 1                   │
│    İllərə görə   2021:1  2014:2                           │
╰──────────────────────────────────────────────────────────╯

CVE             Ciddilik   Bal  İl    Təsvir
CVE-2021-44228  CRITICAL  10.0  2021  Apache Log4j2 JNDI RCE (Log4Shell)
CVE-2014-6271   CRITICAL   9.8  2014  GNU Bash Shellshock
CVE-2014-0160   HIGH       7.5  2014  OpenSSL Heartbleed
```

## Why

CVE data is public and huge, but there's no simple way to keep a *personal,
organised* set of the ones you care about. Cvault is that: fetch by keyword,
severity, or weakness type (CWE), save into themed collections, and export
clean Markdown for notes, blog posts, or a study repo.

No account, no database to install, no API key required. Data comes straight
from [NVD](https://nvd.nist.gov/), the U.S. government's National Vulnerability Database.

## Install

```bash
git clone https://github.com/<you>/cvault
cd cvault
python3 -m pip install -r requirements.txt   # just 'rich'
python3 cvault.py list
```

An NVD API key is optional but makes fetching faster. Get one free at
<https://nvd.nist.gov/developers/request-an-api-key> and set it:

```bash
export NVD_API_KEY=your-key-here
```

Without a key, fetching is rate-limited to 5 requests per 30 seconds (Cvault
waits automatically, so it still works — just slower for large fetches).

## Commands

```
cvault.py fetch <keyword> -k <name>     search NVD and add results to a collection
    --ciddilik CRITICAL                 filter by CVSS v3 severity
    --cwe CWE-89                         filter by weakness type
    --limit 100                         max results
    --qeyd "note"                       attach a note to the collection

cvault.py add <CVE-ID...> -k <name>     add specific CVEs by ID
cvault.py show <CVE-ID>                 full detail of one CVE
cvault.py list                          all collections
cvault.py view <name>                   show a collection
    --axtar log4j                       search within it
    --yalnız CRITICAL                   filter by severity
cvault.py export <name> --fayl out.md   export to Markdown
cvault.py remove <CVE-ID...> -k <name>  remove CVEs from a collection
cvault.py delete <name>                 delete a whole collection
```

## Examples

Build a collection of critical SQL-injection vulnerabilities:

```bash
python3 cvault.py fetch --ciddilik CRITICAL --cwe CWE-89 -k sql-injection --limit 50
```

Collect everything about a product you're researching:

```bash
python3 cvault.py fetch wordpress -k wordpress-audit --limit 100
python3 cvault.py view wordpress-audit --yalnız CRITICAL
```

Keep a study notebook of the CVEs you've learned:

```bash
python3 cvault.py add CVE-2019-0708 -k learned --qeyd "BlueKeep — RDP, studied 2026-08"
python3 cvault.py export learned --fayl my-cve-notes.md
```

## How it works

```
NVD API  ──►  parse (model.py)  ──►  collection (store.py)  ──►  view / export
   │                                      │
rate-limited,                      one JSON file per
retried (nvd.py)                   collection, dedup by CVE ID
```

- **`nvd.py`** — API client that respects NVD's rate limit and retries on 429/503.
- **`model.py`** — turns a raw NVD record into a clean `CVE` object; prefers CVSS
  v3.1 score over v3.0 over v2, extracts CWEs and references.
- **`store.py`** — each collection is a plain JSON file; adding an existing CVE
  updates it instead of duplicating.
- **`report.py`** — `rich` terminal tables and Markdown export with NVD links.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

17 tests, all offline (the NVD response is mocked) — parsing, CVSS version
priority, collection storage, dedup, search, and Markdown export.

## Roadmap

- KEV flag — mark CVEs on CISA's Known Exploited Vulnerabilities list
- EPSS score — probability a CVE will be exploited
- HTML export with severity charts
- `diff` between two collections
- Watch mode — alert when a new CVE matches a saved query

## License

MIT
