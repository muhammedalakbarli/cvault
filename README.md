# Cvault

[![tests](https://github.com/muhammedalakbarli/cvault/actions/workflows/tests.yml/badge.svg)](https://github.com/muhammedalakbarli/cvault/actions/workflows/tests.yml)

A command-line vulnerability triage tool. Point it at your project and it tells you
**which vulnerabilities to fix first** - and exactly what to upgrade to.

It doesn't just list CVEs. It ranks them by combining four signals every security team
relies on:

- **CVSS** - how severe is it?
- **CISA KEV** - is it *actually being exploited* right now?
- **EPSS** - how *likely* is it to be exploited in the next 30 days?
- **OSV.dev** - is *your exact package version* affected?

Because a "critical" CVE nobody exploits is often less urgent than a "medium" one in
active ransomware campaigns.

## Scan your project

The daily driver. Read a dependency file, check every pinned package against OSV.dev,
enrich with exploitation data, and rank by priority:

```bash
python3 cvault.py scan requirements.txt
```

```
+------------- Vulnerabilities found --------------+
|    Packages scanned   5                          |
| Vulnerable packages   5                          |
|            Findings   49                          |
|       High priority   3                          |
+--------------------------------------------------+

Priority  Package        CVE             Severity  EPSS  Fix
 88 HIGH   django@3.2.0   CVE-2022-34265  CRITICAL   73%  4.0.6
 77 HIGH   django@3.2.0   CVE-2021-35042  CRITICAL   44%  3.2.5
 70 HIGH   django@3.2.0   CVE-2023-24580  HIGH       63%  4.0.10

Recommended upgrades
  django 3.2.0 -> 6.0.8   fixes 37 CVE(s)
  requests 2.31.0 -> 2.33.0   fixes 3 CVE(s)
```

Supported files: `requirements.txt`, `package-lock.json`, `package.json`,
`poetry.lock`, `Pipfile.lock`, `go.mod`. Point it at a file or a whole project
directory. Only exactly-pinned versions are checked (ranges like `^1.2.0` are skipped -
scan a lockfile for full coverage).

## Curated collections

Beyond scanning, keep themed sets of CVEs - a study notebook, a research list, an
advisory you're tracking:

```bash
python3 cvault.py add CVE-2021-44228 CVE-2019-0708 CVE-2017-0144 -c classics
python3 cvault.py view classics
```

```
+------------------- Fix first --------------------+
|   Triage:  3 URGENT  (actively exploited)        |
|            3 used in ransomware campaigns         |
+--------------------------------------------------+

CVE             Priority     KEV         EPSS  Severity  Year
CVE-2021-44228  100 URGENT   ransomware  100%  CRITICAL  2021   Log4Shell
CVE-2019-0708   100 URGENT   ransomware  100%  CRITICAL  2019   BlueKeep
CVE-2017-0144   100 URGENT   ransomware   99%  HIGH      2017   EternalBlue
```

Notice EternalBlue is only CVSS "HIGH" but ranks **100 URGENT** - because it's used in
ransomware. That's the whole point: severity alone lies.

## Why

You can't patch everything. Real vulnerability management is about **prioritisation** -
and Cvault does exactly what a security engineer does by hand:

1. Pull CVEs from [NVD](https://nvd.nist.gov/) (the U.S. National Vulnerability Database).
2. Enrich them with [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   (is it exploited?) and [EPSS](https://www.first.org/epss/) (will it be?).
3. Compute a single **priority score (0-100)** and rank the list.

All three data sources are free and public. No account, no database, no API key required
(an NVD key just makes fetching faster).

### The priority score

```
if in CISA KEV (actively exploited):
    100  if used in ransomware campaigns
    95   otherwise
else:
    CVSS x 6  +  EPSS x 40      (capped at 89, so KEV always wins)
```

This guarantees anything actively exploited outranks any theoretical vulnerability.

## Install

```bash
git clone https://github.com/muhammedalakbarli/cvault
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
waits automatically, so it still works - just slower for large fetches).

## Commands

```
cvault.py scan <path>                   scan a dependency file or project dir for CVEs
    -c <name>                           also save findings to a collection
cvault.py fetch <keyword> -c <name>     search NVD and add results to a collection
    --severity CRITICAL                 filter by CVSS v3 severity
    --cwe CWE-89                         filter by weakness type
    --limit 100                         max results
    --note "note"                       attach a note to the collection

cvault.py add <CVE-ID...> -c <name>     add specific CVEs by ID
cvault.py show <CVE-ID>                 full detail of one CVE
cvault.py list                          all collections
cvault.py enrich <name>                 add KEV + EPSS exploitation data
cvault.py view <name>                   show a collection (priority-ranked)
    --exploited                            only KEV (actively exploited) ones
    --sort priority|severity         sort order (default: priority)
    --search log4j                       search within it
    --only CRITICAL                   filter by severity
cvault.py export <name> --file out.md   export to Markdown
cvault.py remove <CVE-ID...> -c <name>  remove CVEs from a collection
cvault.py delete <name>                 delete a whole collection
```

## Examples

Build a collection of critical SQL-injection vulnerabilities:

```bash
python3 cvault.py fetch --severity CRITICAL --cwe CWE-89 -c sql-injection --limit 50
```

Collect everything about a product you're researching:

```bash
python3 cvault.py fetch wordpress -c wordpress-audit --limit 100
python3 cvault.py view wordpress-audit --only CRITICAL
```

Keep a study notebook of the CVEs you've learned:

```bash
python3 cvault.py add CVE-2019-0708 -c learned --note "BlueKeep - RDP, studied 2026-08"
python3 cvault.py export learned --file my-cve-notes.md
```

## How it works

```
NVD API  -->  parse (model.py)  -->  collection (store.py)  -->  view / export
   |                                      |
rate-limited,                      one JSON file per
retried (nvd.py)                   collection, dedup by CVE ID
```

- **`osv.py`** - queries OSV.dev per package (in parallel) for version-precise matches.
- **`cvss.py`** - computes the CVSS v3.1 base score from a vector string, no API needed.
- **`parsers.py`** - reads dependency files into (ecosystem, name, version) tuples.
- **`nvd.py`** - API client that respects NVD's rate limit and retries on 429/503.
- **`model.py`** - turns a raw NVD record into a clean `CVE` object; prefers CVSS
  v3.1 score over v3.0 over v2, extracts CWEs and references.
- **`store.py`** - each collection is a plain JSON file; adding an existing CVE
  updates it instead of duplicating.
- **`report.py`** - `rich` terminal tables and Markdown export with NVD links.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

35 tests, all offline (network responses are mocked) - NVD/OSV parsing, the CVSS
base-score calculator, dependency-file parsers, KEV/EPSS enrichment, the priority
formula, finding dedup, collection storage, search, and Markdown export.

## Data sources

| Source | What | Cost |
|---|---|---|
| [NVD](https://nvd.nist.gov/) | CVE records, CVSS scores, CWEs | Free (optional API key) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited list | Free, no key |
| [EPSS](https://www.first.org/epss/) | Exploitation probability | Free, no key |
| [OSV.dev](https://osv.dev/) | Package-version to vulnerability matching | Free, no key |

## Roadmap

- [x] **KEV flag** - CISA Known Exploited Vulnerabilities
- [x] **EPSS score** - exploitation probability
- [x] **Priority ranking** - combined fix-first score
- [x] **Dependency scan** - version-precise matching via OSV.dev (`requirements.txt`,
      `package-lock.json`, `poetry.lock`, `Pipfile.lock`, `go.mod`)
- [ ] HTML export with priority/severity charts
- [ ] `diff` between two collections (what changed since last scan)
- [ ] Watch mode - alert when a new CVE matches a saved query
- [ ] PyPI package so `pipx run cvault` works

## License

MIT
