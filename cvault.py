#!/usr/bin/env python3
"""Cvault — CVE kolleksiyaları qurmaq üçün əmr sətri aləti.

Nümunələr:
    python3 cvault.py fetch log4j --kolleksiya log4shell --limit 30
    python3 cvault.py fetch --ciddilik CRITICAL --cwe CWE-89 --kolleksiya sql-injection
    python3 cvault.py add CVE-2021-44228 --kolleksiya oyrendiklerim
    python3 cvault.py show CVE-2021-44228
    python3 cvault.py list
    python3 cvault.py view log4shell
    python3 cvault.py export log4shell --fayl log4shell.md
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvault import __version__
from cvault.enrich import EnrichError, KEVCatalog, enrich as enrich_cves
from cvault.nvd import NVDClient, NVDError
from cvault.report import (console, cve_table, show_cve, show_stats,
                            to_markdown, triage_summary)
from cvault.store import Collection


def cmd_fetch(args: argparse.Namespace) -> int:
    """NVD-dən CVE çəkib kolleksiyaya yazır."""
    client = NVDClient()
    col = Collection.load(args.kolleksiya)
    if args.qeyd:
        col.note = args.qeyd

    açar = "var" if client.api_key else "yox (sürət limitli)"
    console.print(f"[dim]NVD-dən çəkilir… API açarı: {açar}[/]")

    yeni = 0
    try:
        with console.status("[cyan]Çəkilir…") as status:
            def on_page(got: int, total: int) -> None:
                status.update(f"[cyan]Çəkilir… {got}/{total}")
            for cve in client.search(
                keyword=args.açar_söz,
                severity=args.ciddilik,
                cwe=args.cwe,
                limit=args.limit,
                on_page=on_page,
            ):
                if col.add(cve):
                    yeni += 1
    except NVDError as e:
        console.print(f"[red]NVD xətası:[/] {e}")
        return 2
    except KeyboardInterrupt:
        console.print("\n[yellow]Dayandırıldı — indiyə qədər çəkilənlər saxlanılır.[/]")

    if not args.xam:
        _enrich_collection(col)
    col.save()
    console.print(f"[green]{yeni} yeni CVE əlavə edildi[/] "
                  f"→ [bold]{col.name}[/] (cəmi {col.stats['say']})")
    console.print()
    show_stats(col)
    return 0


def _enrich_collection(col):
    """Kolleksiyanı KEV + EPSS ilə zənginləşdirir."""
    cves = list(col.cves.values())
    if not cves:
        return
    try:
        with console.status("[cyan]KEV + EPSS ilə zənginləşdirilir..."):
            k, e = enrich_cves(cves)
        for c in cves:
            col.cves[c.id] = c
        tecili = sum(1 for c in cves if c.kev)
        msg = f"[dim]Zənginləşdi: {k} istismar olunan (KEV), {e} EPSS bali[/]"
        if tecili:
            msg += f"  [bold red]· {tecili} TECILI[/]"
        console.print(msg)
    except EnrichError as ex:
        console.print(f"[yellow]Zənginləşdirmə atlandi (offline?): {ex}[/]")


def cmd_add(args: argparse.Namespace) -> int:
    client = NVDClient()
    col = Collection.load(args.kolleksiya)
    added = 0
    for cid in args.cve:
        try:
            cve = client.by_id(cid)
        except NVDError as e:
            console.print(f"[red]{cid}: {e}[/]")
            continue
        if cve is None:
            console.print(f"[yellow]{cid}: tapılmadı[/]")
            continue
        col.add(cve)
        added += 1
        console.print(f"[green]+ {cve.id}[/] {cve.severity} {cve.score} — {cve.description[:50]}")
    if added:
        _enrich_collection(col)
    col.save()
    console.print(f"\n[bold]{added} CVE[/] → {col.name} (cəmi {col.stats['say']})")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    client = NVDClient()
    try:
        cve = client.by_id(args.cve)
    except NVDError as e:
        console.print(f"[red]{e}[/]")
        return 2
    if cve is None:
        console.print(f"[yellow]{args.cve} tapılmadı[/]")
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
        console.print("[dim]Hələ kolleksiya yoxdur. Başlamaq üçün:[/] "
                      "python3 cvault.py fetch log4j --kolleksiya ilk")
        return 0
    from rich.table import Table
    t = Table(title="Kolleksiyalar", box=None, header_style="bold")
    t.add_column("Ad", style="cyan")
    t.add_column("CVE sayı", justify="right")
    for ad, say in cols:
        t.add_row(ad, str(say))
    console.print(t)
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    col = Collection.load(args.kolleksiya)
    if not col.cves:
        console.print(f"[yellow]'{args.kolleksiya}' boşdur və ya yoxdur.[/]")
        return 1
    cves = col.search(args.axtar) if args.axtar else col.all()
    if args.yalnız:
        cves = [c for c in cves if c.severity == args.yalnız.upper()]
    if args.tecili:
        cves = [c for c in cves if c.kev]
    enriched = any(c.epss or c.kev for c in col.cves.values())
    if args.sirala == "prioritet" and enriched:
        cves = sorted(cves, key=lambda c: -c.priority)
    show_stats(col)
    triage_summary(col)
    console.print()
    console.print(cve_table(cves, title=f"{col.name} ({len(cves)} CVE)", enriched=enriched))
    if not enriched:
        console.print("[dim]Ipucu: istismar melumati ucun -> python3 cvault.py enrich "
                      + col.name + "[/]")
    return 0


def cmd_enrich(args):
    """Movcud kolleksiyani KEV + EPSS ile yenileyir."""
    col = Collection.load(args.kolleksiya)
    if not col.cves:
        console.print(f"[yellow]'{args.kolleksiya}' bosdur ve ya yoxdur.[/]")
        return 1
    _enrich_collection(col)
    col.save()
    console.print()
    show_stats(col)
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    col = Collection.load(args.kolleksiya)
    if not col.cves:
        console.print(f"[yellow]'{args.kolleksiya}' boşdur və ya yoxdur.[/]")
        return 1
    md = to_markdown(col)
    if args.fayl:
        Path(args.fayl).write_text(md, encoding="utf-8")
        console.print(f"[green]Yazıldı:[/] {args.fayl} ({col.stats['say']} CVE)")
    else:
        print(md)
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    col = Collection.load(args.kolleksiya)
    n = sum(col.remove(cid) for cid in args.cve)
    col.save()
    console.print(f"[green]{n} CVE silindi[/] → {col.name}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    col = Collection.load(args.kolleksiya)
    if col.delete():
        console.print(f"[green]Kolleksiya silindi:[/] {args.kolleksiya}")
    else:
        console.print(f"[yellow]Tapılmadı:[/] {args.kolleksiya}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cvault",
        description="Cvault — açıq NVD məlumatlarından CVE kolleksiyaları qur",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""nümunələr:
  cvault.py fetch log4j --kolleksiya log4shell --limit 30
  cvault.py fetch --ciddilik CRITICAL --cwe CWE-89 -k sql-injection
  cvault.py add CVE-2021-44228 CVE-2014-6271 -k klassiklər
  cvault.py view log4shell --yalnız CRITICAL
  cvault.py export log4shell --fayl log4shell.md
  cvault.py enrich log4shell              KEV + EPSS istismar məlumatı əlavə et
  cvault.py view log4shell --tecili       yalnız real istismar olunanlar
""")
    p.add_argument("-v", "--version", action="version", version=f"Cvault {__version__}")
    sub = p.add_subparsers(dest="əmr", required=True)

    f = sub.add_parser("fetch", help="NVD-dən axtarıb kolleksiyaya çək")
    f.add_argument("açar_söz", nargs="?", help="açar söz (məs. log4j, sudo, wordpress)")
    f.add_argument("-k", "--kolleksiya", required=True, help="kolleksiya adı")
    f.add_argument("--ciddilik", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="CVSS v3 ciddiliyi")
    f.add_argument("--cwe", help="zəiflik tipi (məs. CWE-89 = SQL injection)")
    f.add_argument("--limit", type=int, default=50, help="maksimum CVE sayı (standart 50)")
    f.add_argument("--qeyd", help="kolleksiyaya izah əlavə et")
    f.add_argument("--xam", action="store_true", help="KEV+EPSS zənginləşdirməsini söndür")
    f.set_defaults(func=cmd_fetch)

    a = sub.add_parser("add", help="konkret CVE(-ləri) kolleksiyaya əlavə et")
    a.add_argument("cve", nargs="+", help="CVE ID-ləri")
    a.add_argument("-k", "--kolleksiya", required=True)
    a.set_defaults(func=cmd_add)

    s = sub.add_parser("show", help="bir CVE-nin tam detalını göstər")
    s.add_argument("cve", help="CVE ID")
    s.set_defaults(func=cmd_show)

    ls = sub.add_parser("list", help="bütün kolleksiyaları göstər")
    ls.set_defaults(func=cmd_list)

    v = sub.add_parser("view", help="kolleksiyanı göstər")
    v.add_argument("kolleksiya")
    v.add_argument("--axtar", help="kolleksiya daxilində axtar")
    v.add_argument("--yalnız", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], help="yalnız bu ciddilik")
    v.add_argument("--sirala", choices=["prioritet", "ciddilik"], default="prioritet",
                   help="sıralama (standart: prioritet)")
    v.add_argument("--tecili", action="store_true", help="yalnız KEV (real istismar olunan)")
    v.set_defaults(func=cmd_view)

    en = sub.add_parser("enrich", help="kolleksiyanı KEV + EPSS ilə zənginləşdir")
    en.add_argument("kolleksiya")
    en.set_defaults(func=cmd_enrich)

    e = sub.add_parser("export", help="kolleksiyanı Markdown-a ixrac et")
    e.add_argument("kolleksiya")
    e.add_argument("--fayl", help="çıxış faylı (verilməsə ekrana yazır)")
    e.set_defaults(func=cmd_export)

    rm = sub.add_parser("remove", help="kolleksiyadan CVE sil")
    rm.add_argument("cve", nargs="+")
    rm.add_argument("-k", "--kolleksiya", required=True)
    rm.set_defaults(func=cmd_remove)

    d = sub.add_parser("delete", help="bütöv kolleksiyanı sil")
    d.add_argument("kolleksiya")
    d.set_defaults(func=cmd_delete)

    return p


def main() -> int:
    args = build_parser().parse_args()
    try:
        return args.func(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Dayandırıldı.[/]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
