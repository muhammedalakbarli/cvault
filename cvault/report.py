"""Terminal and Markdown reports."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .model import CVE
from .store import Collection

console = Console()

PRIO_COLOR = {
    "URGENT": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "dim",
}

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "NONE": "dim",
    "": "dim",
}


def sev_text(cve: CVE) -> Text:
    return Text(f"{cve.severity or '-':8s}", style=SEV_COLOR.get(cve.severity, "dim"))


def cve_table(cves: list[CVE], title: str = "", enriched: bool = False) -> Table:
    t = Table(title=title or None, box=None, header_style="bold", pad_edge=False)
    t.add_column("CVE", style="cyan", no_wrap=True)
    if enriched:
        t.add_column("Priority", justify="right")
        t.add_column("KEV")
        t.add_column("EPSS", justify="right")
    t.add_column("Severity")
    t.add_column("Score", justify="right")
    t.add_column("Year", style="dim")
    t.add_column("Description", overflow="ellipsis", max_width=48 if enriched else 64)
    for c in cves:
        row = [c.id]
        if enriched:
            prio = Text(f"{c.priority} {c.priority_label}",
                        style=PRIO_COLOR.get(c.priority_label, "dim"))
            kev = Text("exploited" if c.kev else "-",
                       style="bold red" if c.kev else "dim")
            if c.kev_ransomware:
                kev = Text("ransomware", style="bold white on red")
            epss = Text(f"{c.epss*100:.0f}%" if c.epss else "-",
                        style="red" if c.epss > 0.5 else "dim")
            row += [prio, kev, epss]
        row += [sev_text(c), f"{c.score:.1f}" if c.score else "-", c.year, c.description]
        t.add_row(*row)
    return t


def show_cve(cve: CVE) -> None:
    body = Table.grid(padding=(0, 2))
    body.add_column(style="dim", justify="right")
    body.add_column()
    prio = Text(f"{cve.priority}  {cve.priority_label}", style=PRIO_COLOR.get(cve.priority_label, "dim"))
    body.add_row("Priority", prio)
    body.add_row("Severity", sev_text(cve) + Text(f"  {cve.score}  (CVSS {cve.cvss_version})"))
    if cve.kev:
        kev_txt = Text("YES - on CISA's exploited list", style="bold red")
        if cve.kev_ransomware:
            kev_txt.append("  - used in ransomware campaigns", style="bold white on red")
        if cve.kev_due:
            kev_txt.append(f"  - patch due: {cve.kev_due}", style="dim")
        body.add_row("Exploited (KEV)", kev_txt)
    if cve.epss:
        body.add_row("EPSS probability",
                     Text(f"{cve.epss*100:.1f}%  (higher than {cve.epss_percentile*100:.0f}% of all CVEs)",
                          style="red" if cve.epss > 0.5 else "yellow"))
    body.add_row("Published", cve.published)
    body.add_row("Status", cve.status)
    if cve.cwes:
        body.add_row("CWE", ", ".join(cve.cwes))
    if cve.vector:
        body.add_row("Vector", cve.vector)
    body.add_row("Description", Text(cve.description, style="white"))
    if cve.refs:
        refs = "\n".join(f"- {r}" for r in cve.refs[:5])
        body.add_row("References", Text(refs, style="dim blue"))
    console.print(Panel(body, title=f"[bold cyan]{cve.id}[/]",
                        border_style=SEV_COLOR.get(cve.severity, "dim"), padding=(1, 2)))


def triage_summary(col: Collection) -> None:
    """Professional triage header: how many need immediate action."""
    cves = list(col.cves.values())
    if not any(c.kev or c.epss for c in cves):
        return
    urgent = [c for c in cves if c.priority >= 95]
    high = [c for c in cves if 70 <= c.priority < 95]
    ransomware = [c for c in cves if c.kev_ransomware]

    line = Text()
    line.append("  Triage:  ", style="bold")
    if urgent:
        line.append(f"{len(urgent)} URGENT", style="bold white on red")
        line.append("  (actively exploited - patch now)\n", style="dim")
    else:
        line.append("no urgent vulnerabilities\n", style="green")
    if ransomware:
        line.append("           ", style="")
        line.append(f"{len(ransomware)} used in ransomware campaigns\n", style="red")
    if high:
        line.append("           ", style="")
        line.append(f"{len(high)} high priority (likely to be exploited)\n", style="yellow")
    console.print(Panel(line, border_style="red" if urgent else "green",
                        title="[bold]Fix first", padding=(0, 1)))


def show_stats(col: Collection) -> None:
    s = col.stats
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", justify="right")
    grid.add_column(style="bold")
    grid.add_row("Collection", col.name)
    if col.note:
        grid.add_row("Note", col.note)
    grid.add_row("Total CVEs", str(s["count"]))

    sev_line = Text()
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = s["severity"].get(sev, 0)
        if n:
            sev_line.append(f"{sev.title()}: {n}   ", style=SEV_COLOR[sev])
    if sev_line.plain:
        grid.add_row("By severity", sev_line)

    if s["year"]:
        years = sorted(s["year"].items(), reverse=True)[:6]
        grid.add_row("By year", "  ".join(f"{y}:{n}" for y, n in years))
    console.print(Panel(grid, title="[bold]Collection stats", border_style="cyan"))


def to_markdown(col: Collection) -> str:
    s = col.stats
    lines = [f"# CVE Collection: {col.name}", ""]
    if col.note:
        lines += [f"> {col.note}", ""]
    lines += [f"**Total:** {s['count']} CVEs  -  "
              + "  ".join(f"{k.title()}: {v}" for k, v in sorted(
                  s["severity"].items(),
                  key=lambda kv: -{'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}.get(kv[0], 0)))
              , ""]

    enriched = any(c.epss or c.kev for c in col.cves.values())
    kev_count = sum(1 for c in col.cves.values() if c.kev)
    if enriched:
        lines += [f"**Actively exploited (KEV): {kev_count}**", ""]
        lines += ["| Priority | CVE | KEV | EPSS | Severity | Year | Description |",
                  "|---|---|---|---|---|---|---|"]
        rows = sorted(col.all(), key=lambda c: -c.priority)
        for c in rows:
            desc = c.description.replace("|", "\\|")[:90]
            link = f"[{c.id}](https://nvd.nist.gov/vuln/detail/{c.id})"
            kev = "ransomware" if c.kev_ransomware else ("yes" if c.kev else "-")
            epss = f"{c.epss*100:.0f}%" if c.epss else "-"
            lines.append(f"| **{c.priority} {c.priority_label}** | {link} | {kev} | {epss} "
                         f"| {c.severity or '-'} | {c.year} | {desc} |")
    else:
        lines += ["| CVE | Severity | Score | Year | CWE | Description |",
                  "|---|---|---|---|---|---|"]
        for c in col.all():
            cwe = ", ".join(c.cwes[:2])
            desc = c.description.replace("|", "\\|")[:110]
            link = f"[{c.id}](https://nvd.nist.gov/vuln/detail/{c.id})"
            lines.append(f"| {link} | {c.severity or '-'} | {c.score or '-'} | {c.year} | {cwe} | {desc} |")
    lines += ["", "*Generated with Cvault from NVD, CISA KEV and FIRST EPSS data.*"]
    return "\n".join(lines)


def scan_report(findings, packages_scanned: int, errors: list[str]) -> None:
    """Render a dependency-scan result: what's vulnerable and what to upgrade."""
    from collections import defaultdict

    vulnerable_pkgs = {(f.ecosystem, f.package, f.version) for f in findings}
    urgent = [f for f in findings if f.priority >= 95]
    high = [f for f in findings if 70 <= f.priority < 95]

    # summary
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", justify="right")
    grid.add_column(style="bold")
    grid.add_row("Packages scanned", str(packages_scanned))
    grid.add_row("Vulnerable packages", str(len(vulnerable_pkgs)))
    grid.add_row("Findings", str(len(findings)))
    if urgent:
        grid.add_row("Urgent", Text(str(len(urgent)), style="bold white on red"))
    if high:
        grid.add_row("High priority", Text(str(len(high)), style="bold red"))
    if errors:
        grid.add_row("Query errors", Text(str(len(errors)), style="yellow"))
    title = "[bold green]No known vulnerabilities[/]" if not findings else "[bold red]Vulnerabilities found[/]"
    console.print(Panel(grid, title=title, border_style="green" if not findings else "red"))

    if not findings:
        return

    # findings table, highest priority first
    t = Table(box=None, header_style="bold", pad_edge=False, title="\nFindings (highest priority first)")
    t.add_column("Priority", justify="right")
    t.add_column("Package", style="cyan")
    t.add_column("CVE", style="cyan")
    t.add_column("Severity")
    t.add_column("EPSS", justify="right")
    t.add_column("Fix", style="green")
    for f in sorted(findings, key=lambda x: -x.priority):
        prio = Text(f"{f.priority} {f.cve.priority_label}",
                    style=PRIO_COLOR.get(f.cve.priority_label, "dim"))
        kev_mark = " KEV" if f.cve.kev else ""
        epss = f"{f.cve.epss*100:.0f}%" if f.cve.epss else "-"
        t.add_row(prio, f"{f.package}@{f.version}", f.cve.id + kev_mark,
                  sev_text(f.cve), epss,
                  f.fixed_version or "-")
    console.print(t)

    # recommended upgrades - the actionable takeaway
    upgrades: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for f in findings:
        if f.fixed_version:
            upgrades[(f.ecosystem, f.package, f.version)].add(f.fixed_version)
    if upgrades:
        console.print("\n[bold]Recommended upgrades[/]")
        for (eco, pkg, ver), fixes in sorted(upgrades.items()):
            target = sorted(fixes, key=lambda v: [int(x) if x.isdigit() else x
                                                  for x in v.replace("-", ".").split(".")])[-1]
            n = sum(1 for f in findings if f.package == pkg and f.version == ver)
            console.print(f"  [cyan]{pkg}[/] {ver} [dim]->[/] [green]{target}[/]  "
                          f"[dim]fixes {n} CVE(s)[/]")


BANNER = r"""
   __________   _____       ____
  / ____/ __ \ / ___/__  __/ / /_
 / /   / / / / \__ \/ / / / / __/
/ /___/ /_/ / ___/ / /_/ / / /_
\____/\____/ /____/\__,_/_/\__/
"""


def show_banner(engine_info: dict | None = None) -> None:
    """Print the Cvault banner (Metasploit-style header)."""
    from cvault import __version__
    text = Text()
    text.append(BANNER.strip("\n"), style="bold cyan")
    text.append(f"\n\n  Cvault v{__version__}", style="bold white")
    text.append("  -  vulnerability triage from the command line\n", style="dim")
    text.append("  Sources: ", style="dim")
    text.append("NVD", style="cyan")
    text.append(" + ", style="dim")
    text.append("CISA KEV", style="red")
    text.append(" + ", style="dim")
    text.append("FIRST EPSS", style="yellow")
    text.append(" + ", style="dim")
    text.append("OSV.dev", style="green")
    console.print(Panel(text, border_style="cyan", padding=(0, 2)))
