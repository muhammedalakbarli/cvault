# Cvault

Build curated collections of CVEs from the command line. Search the public NVD
database, save vulnerabilities into named collections, and export them to Markdown.

A vulnerability triage tool. It doesn't just list CVEs — it tells you **which ones to
fix first**, by combining three signals every security team relies on:

- **CVSS** — how severe is it?
- **CISA KEV** — is it *actually being exploited* right now?
- **EPSS** — how *likely* is it to be exploited in the next 30 days?

Because a "critical" CVE nobody exploits is often less urgent than a "medium" one that's
in active ransomware campaigns.

```bash
python3 cvault.py add CVE-2021-44228 CVE-2019-0708 CVE-2017-0144 -k classics
python3 cvault.py view classics
```

```
╭───────────────── İlk növbədə düzəlt ─────────────────╮
│   Triaj:  3 TƏCİLİ  (real istismar olunur — yamaq)   │
│           3 ransomware kampaniyalarında istifadə     │
╰──────────────────────────────────────────────────────╯

CVE             Prioritet     KEV          EPSS  Ciddilik   İl
CVE-2021-44228  100 TƏCİLİ    ● ransomware 100%  CRITICAL  2021   Log4Shell
CVE-2019-0708   100 TƏCİLİ    ● ransomware 100%  CRITICAL  2019   BlueKeep
CVE-2017-0144   100 TƏCİLİ    ● ransomware  99%  HIGH      2017   EternalBlue
```

Notice EternalBlue is only CVSS "HIGH" but ranks **100 TƏCİLİ** — because it's used in
ransomware. That's the whole point: severity alone lies.

## Why

You can't patch everything. Real vulnerability management is about **prioritisation** —
and Cvault does exactly what a security engineer does by hand:

1. Pull CVEs from [NVD](https://nvd.nist.gov/) (the U.S. National Vulnerability Database).
2. Enrich them with [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   (is it exploited?) and [EPSS](https://www.first.org/epss/) (will it be?).
3. Compute a single **priority score (0–100)** and rank the list.

All three data sources are free and public. No account, no database, no API key required
(an NVD key just makes fetching faster).

### The priority score

```
if in CISA KEV (actively exploited):
    100  if used in ransomware campaigns
    95   otherwise
else:
    CVSS × 6  +  EPSS × 40      (capped at 89, so KEV always wins)
```

This guarantees anything actively exploited outranks any theoretical vulnerability.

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
cvault.py enrich <name>                 add KEV + EPSS exploitation data
cvault.py view <name>                   show a collection (priority-ranked)
    --tecili                            only KEV (actively exploited) ones
    --sirala prioritet|ciddilik         sort order (default: priority)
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

26 tests, all offline (network responses are mocked) — parsing, CVSS version
priority, KEV/EPSS enrichment, the priority formula, collection storage, dedup,
search, and Markdown export.

## Data sources

| Source | What | Cost |
|---|---|---|
| [NVD](https://nvd.nist.gov/) | CVE records, CVSS scores, CWEs | Free (optional API key) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited list | Free, no key |
| [EPSS](https://www.first.org/epss/) | Exploitation probability | Free, no key |

## Roadmap

- [x] **KEV flag** — CISA Known Exploited Vulnerabilities
- [x] **EPSS score** — exploitation probability
- [x] **Priority ranking** — combined fix-first score
- [ ] Dependency scan — read `requirements.txt` / `package.json` with **version-precise**
      CPE matching (keyword matching is too noisy to ship)
- [ ] HTML export with priority/severity charts
- [ ] `diff` between two collections (what changed since last scan)
- [ ] Watch mode — alert when a new CVE matches a saved query
- [ ] PyPI package so `pipx run cvault` works

## License

MIT
