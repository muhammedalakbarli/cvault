#!/usr/bin/env python3
"""Cvault - a command-line tool for building CVE collections.

Examples:
    python3 cvault.py fetch log4j --collection log4shell --limit 30
    python3 cvault.py fetch --severity CRITICAL --cwe CWE-89 --collection sql-injection
    python3 cvault.py add CVE-2021-44228 --collection learned
    python3 cvault.py show CVE-2021-44228
    python3 cvault.py list
    python3 cvault.py view log4shell
    python3 cvault.py export log4shell --file log4shell.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvault import __version__
from cvault.enrich import EnrichError, KEVCatalog, enrich as enrich_cves
from cvault.nvd import NVDClient, NVDError
from cvault.osv import OSVClient, dedup_findings
from cvault.parsers import SUPPORTED, parse_file
from cvault.report import (console, cve_table, scan_report, show_banner,
                           show_cve, show_stats, to_markdown, triage_summary)
from cvault.store import Collection


def _enrich_collection(col: Collection) -> None:
    """Enrich a collection with KEV + EPSS data."""
    cves = list(col.cves.values())
    if not cves:
        return
    try:
        with console.status("[cyan]Enriching with KEV + EPSS..."):
            k, e = enrich_cves(cves)
        for c in cves:
            col.cves[c.id] = c
        urgent = sum(1 for c in cves if c.kev)
        msg = f"[dim]Enriched: {k} actively exploited (KEV), {e} EPSS scores[/]"
        if urgent:
            msg += f"  [bold red]- {urgent} URGENT[/]"
        console.print(msg)
    except EnrichError as ex:
        console.print(f"[yellow]Enrichment skipped (offline?): {ex}[/]")


def cmd_fetch(args: argparse.Namespace) -> int:
    """Fetch CVEs from NVD into a collection."""
    client = NVDClient()
    col = Collection.load(args.collection)
    if args.note:
        col.note = args.note

    key = "set" if client.api_key else "none (rate-limited)"
    console.print(f"[dim]Fetching from NVD... API key: {key}[/]")

    new = 0
    try:
        with console.status("[cyan]Fetching...") as status:
            def on_page(got: int, total: int) -> None:
                status.update(f"[cyan]Fetching... {got}/{total}")
            for cve in client.search(
                keyword=args.keyword,
                severity=args.severity,
                cwe=args.cwe,
                limit=args.limit,
                on_page=on_page,
            ):
                if col.add(cve):
                    new += 1
    except NVDError as e:
        console.print(f"[red]NVD error:[/] {e}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped - what was fetched so far is kept.[/]")

    if not args.raw:
        _enrich_collection(col)
    col.save()
    console.print(f"[green]{new} new CVEs added[/] "
                  f"-> [bold]{col.name}[/] (total {col.stats['count']})")
    console.print()
    show_stats(col)
    return 0


def cmd_add(args: argparse.Namespace) -> int:
    client = NVDClient()
    col = Collection.load(args.collection)
    added = 0
    for cid in args.cve:
        try:
            cve = client.by_id(cid)
        except NVDError as e:
            console.print(f"[red]{cid}: {e}[/]")
            continue
        if cve is None:
            console.print(f"[yellow]{cid}: not found[/]")
            continue
        col.add(cve)
        added += 1
        console.print(f"[green]+ {cve.id}[/] {cve.severity} {cve.score} - {cve.description[:50]}")
    if added:
        _enrich_collection(col)
    col.save()
    console.print(f"\n[bold]{added} CVEs[/] -> {col.name} (total {col.stats['count']})")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    client = NVDClient()
    try:
        cve = client.by_id(args.cve)
    except NVDError as e:
        console.print(f"[red]{e}[/]")
        return 2
    if cve is None:
        console.print(f"[yellow]{args.cve} not found[/]")
        return 1
    try:
        enrich_cves([cve])
    except EnrichError:
        pass
    show_cve(cve)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    cols = Collection.list_all()
    if not cols:
        console.print("[dim]No collections yet. To start:[/] "
                      "python3 cvault.py fetch log4j --collection first")
        return 0
    from rich.table import Table
    t = Table(title="Collections", box=None, header_style="bold")
    t.add_column("Name", style="cyan")
    t.add_column("CVEs", justify="right")
    for name, count in cols:
        t.add_row(name, str(count))
    console.print(t)
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    col = Collection.load(args.collection)
    if not col.cves:
        console.print(f"[yellow]'{args.collection}' is empty or does not exist.[/]")
        return 1
    cves = col.search(args.search) if args.search else col.all()
    if args.only:
        cves = [c for c in cves if c.severity == args.only.upper()]
    if args.exploited:
        cves = [c for c in cves if c.kev]
    enriched = any(c.epss or c.kev for c in col.cves.values())
    if args.sort == "priority" and enriched:
        cves = sorted(cves, key=lambda c: -c.priority)
    show_stats(col)
    triage_summary(col)
    console.print()
    console.print(cve_table(cves, title=f"{col.name} ({len(cves)} CVEs)", enriched=enriched))
    if not enriched:
        console.print("[dim]Tip: add exploitation data with -> python3 cvault.py enrich "
                      + col.name + "[/]")
    return 0


def cmd_enrich(args: argparse.Namespace) -> int:
    """Update an existing collection with KEV + EPSS data."""
    col = Collection.load(args.collection)
    if not col.cves:
        console.print(f"[yellow]'{args.collection}' is empty or does not exist.[/]")
        return 1
    _enrich_collection(col)
    col.save()
    console.print()
    show_stats(col)
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    col = Collection.load(args.collection)
    if not col.cves:
        console.print(f"[yellow]'{args.collection}' is empty or does not exist.[/]")
        return 1
    md = to_markdown(col)
    if args.file:
        Path(args.file).write_text(md, encoding="utf-8")
        console.print(f"[green]Written:[/] {args.file} ({col.stats['count']} CVEs)")
    else:
        print(md)
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    col = Collection.load(args.collection)
    n = sum(col.remove(cid) for cid in args.cve)
    col.save()
    console.print(f"[green]{n} CVEs removed[/] -> {col.name}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    col = Collection.load(args.collection)
    if col.delete():
        console.print(f"[green]Collection deleted:[/] {args.collection}")
    else:
        console.print(f"[yellow]Not found:[/] {args.collection}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan a project's dependency file for known vulnerabilities via OSV.dev."""
    target = Path(args.path).expanduser()
    if not target.exists():
        console.print(f"[red]Not found:[/] {target}")
        return 2

    # collect dependency files (a single file, or a directory to search)
    files = []
    if target.is_file():
        files = [target]
    else:
        for name in SUPPORTED:
            files += list(target.rglob(name))
        files = [f for f in files if "node_modules" not in f.parts]
    if not files:
        console.print(f"[yellow]No supported dependency files found.[/] "
                      f"Supported: {', '.join(SUPPORTED)}")
        return 1

    packages = []
    for f in files:
        try:
            pkgs = parse_file(f)
            packages += pkgs
            console.print(f"[dim]Parsed {f}  ({len(pkgs)} pinned packages)[/]")
        except (ValueError, Exception) as e:
            console.print(f"[yellow]Skipped {f}: {e}[/]")
    # dedup identical packages across files
    packages = sorted(set(packages))
    if not packages:
        console.print("[yellow]No exactly-pinned packages to check.[/] "
                      "(Ranges like ^1.2.0 are skipped — scan a lockfile for full coverage.)")
        return 1

    console.print(f"[dim]Querying OSV.dev for {len(packages)} packages...[/]")
    with console.status("[cyan]Scanning..."):
        findings, errors = OSVClient().scan(packages)
        findings = dedup_findings(findings)
        if findings:
            try:
                enrich_cves([f.cve for f in findings])
            except EnrichError:
                pass
    for err in errors[:5]:
        console.print(f"[yellow]  ! {err}[/]")

    console.print()
    scan_report(findings, len(packages), errors)

    if args.collection and findings:
        col = Collection.load(args.collection)
        for f in findings:
            col.add(f.cve)
        col.save()
        console.print(f"\n[green]Saved {len(findings)} CVEs to collection '{args.collection}'.[/]")
    return 1 if findings else 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cvault",
        description="Cvault - build CVE collections from open NVD data",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  cvault.py scan requirements.txt         scan a dependency file for CVEs
  cvault.py scan . -c my-project          scan a project and save findings
  cvault.py fetch log4j --collection log4shell --limit 30
  cvault.py fetch --severity CRITICAL --cwe CWE-89 -c sql-injection
  cvault.py add CVE-2021-44228 CVE-2014-6271 -c classics
  cvault.py view log4shell --only CRITICAL
  cvault.py enrich log4shell              add KEV + EPSS exploitation data
  cvault.py view log4shell --exploited    only the actively-exploited ones
  cvault.py export log4shell --file log4shell.md
""")
    p.add_argument("-v", "--version", action="version", version=f"Cvault {__version__}")
    sub = p.add_subparsers(dest="command")

    f = sub.add_parser("fetch", help="search NVD and add results to a collection")
    f.add_argument("keyword", nargs="?", help="keyword (e.g. log4j, sudo, wordpress)")
    f.add_argument("-c", "--collection", required=True, help="collection name")
    f.add_argument("--severity", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="CVSS v3 severity")
    f.add_argument("--cwe", help="weakness type (e.g. CWE-89 = SQL injection)")
    f.add_argument("--limit", type=int, default=50, help="max number of CVEs (default 50)")
    f.add_argument("--note", help="attach a note to the collection")
    f.add_argument("--raw", action="store_true", help="skip KEV + EPSS enrichment")
    f.set_defaults(func=cmd_fetch)

    sc = sub.add_parser("scan", help="scan a project's dependencies for known vulnerabilities")
    sc.add_argument("path", help="dependency file or project directory")
    sc.add_argument("-c", "--collection", help="also save findings to this collection")
    sc.set_defaults(func=cmd_scan)

    a = sub.add_parser("add", help="add specific CVE(s) to a collection")
    a.add_argument("cve", nargs="+", help="CVE IDs")
    a.add_argument("-c", "--collection", required=True)
    a.set_defaults(func=cmd_add)

    s = sub.add_parser("show", help="show full detail of one CVE")
    s.add_argument("cve", help="CVE ID")
    s.set_defaults(func=cmd_show)

    ls = sub.add_parser("list", help="list all collections")
    ls.set_defaults(func=cmd_list)

    v = sub.add_parser("view", help="show a collection")
    v.add_argument("collection")
    v.add_argument("--search", help="search within the collection")
    v.add_argument("--only", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="only this severity")
    v.add_argument("--sort", choices=["priority", "severity"], default="priority",
                   help="sort order (default: priority)")
    v.add_argument("--exploited", action="store_true", help="only KEV (actively exploited)")
    v.set_defaults(func=cmd_view)

    en = sub.add_parser("enrich", help="enrich a collection with KEV + EPSS")
    en.add_argument("collection")
    en.set_defaults(func=cmd_enrich)

    e = sub.add_parser("export", help="export a collection to Markdown")
    e.add_argument("collection")
    e.add_argument("--file", help="output file (prints to screen if omitted)")
    e.set_defaults(func=cmd_export)

    rm = sub.add_parser("remove", help="remove CVE(s) from a collection")
    rm.add_argument("cve", nargs="+")
    rm.add_argument("-c", "--collection", required=True)
    rm.set_defaults(func=cmd_remove)

    d = sub.add_parser("delete", help="delete an entire collection")
    d.add_argument("collection")
    d.set_defaults(func=cmd_delete)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not getattr(args, "command", None):
        show_banner()
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
