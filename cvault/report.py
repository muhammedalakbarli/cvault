"""Terminal və Markdown hesabatları."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .model import CVE
from .store import Collection

console = Console()

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "NONE": "dim",
    "": "dim",
}


def sev_text(cve: CVE) -> Text:
    return Text(f"{cve.severity or '—':8s}", style=SEV_COLOR.get(cve.severity, "dim"))


def cve_table(cves: list[CVE], title: str = "") -> Table:
    t = Table(title=title or None, box=None, header_style="bold", pad_edge=False)
    t.add_column("CVE", style="cyan", no_wrap=True)
    t.add_column("Ciddilik")
    t.add_column("Bal", justify="right")
    t.add_column("İl", style="dim")
    t.add_column("Təsvir", overflow="ellipsis", max_width=64)
    for c in cves:
        t.add_row(c.id, sev_text(c), f"{c.score:.1f}" if c.score else "—",
                  c.year, c.description)
    return t


def show_cve(cve: CVE) -> None:
    body = Table.grid(padding=(0, 2))
    body.add_column(style="dim", justify="right")
    body.add_column()
    body.add_row("Ciddilik", sev_text(cve) + Text(f"  {cve.score}  (CVSS {cve.cvss_version})"))
    body.add_row("Yayımlandı", cve.published)
    body.add_row("Status", cve.status)
    if cve.cwes:
        body.add_row("CWE", ", ".join(cve.cwes))
    if cve.vector:
        body.add_row("Vektor", cve.vector)
    body.add_row("Təsvir", Text(cve.description, style="white"))
    if cve.refs:
        refs = "\n".join(f"· {r}" for r in cve.refs[:5])
        body.add_row("İstinadlar", Text(refs, style="dim blue"))
    console.print(Panel(body, title=f"[bold cyan]{cve.id}[/]",
                        border_style=SEV_COLOR.get(cve.severity, "dim"), padding=(1, 2)))


def show_stats(col: Collection) -> None:
    s = col.stats
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", justify="right")
    grid.add_column(style="bold")
    grid.add_row("Kolleksiya", col.name)
    if col.note:
        grid.add_row("Qeyd", col.note)
    grid.add_row("Cəmi CVE", str(s["say"]))

    sev_line = Text()
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        n = s["ciddilik"].get(sev, 0)
        if n:
            sev_line.append(f"{sev.title()}: {n}   ", style=SEV_COLOR[sev])
    if sev_line.plain:
        grid.add_row("Ciddiliyə görə", sev_line)

    if s["il"]:
        illər = sorted(s["il"].items(), reverse=True)[:6]
        grid.add_row("İllərə görə", "  ".join(f"{y}:{n}" for y, n in illər))
    console.print(Panel(grid, title="[bold]Kolleksiya statistikası", border_style="cyan"))


def to_markdown(col: Collection) -> str:
    s = col.stats
    lines = [f"# CVE Kolleksiyası: {col.name}", ""]
    if col.note:
        lines += [f"> {col.note}", ""]
    lines += [f"**Cəmi:** {s['say']} CVE  ·  "
              + "  ".join(f"{k.title()}: {v}" for k, v in sorted(
                  s["ciddilik"].items(), key=lambda kv: -{'CRITICAL':4,'HIGH':3,'MEDIUM':2,'LOW':1}.get(kv[0],0)))
              , ""]
    lines += ["| CVE | Ciddilik | Bal | İl | CWE | Təsvir |",
              "|---|---|---|---|---|---|"]
    for c in col.all():
        cwe = ", ".join(c.cwes[:2])
        desc = c.description.replace("|", "\\|")[:110]
        link = f"[{c.id}](https://nvd.nist.gov/vuln/detail/{c.id})"
        lines.append(f"| {link} | {c.severity or '—'} | {c.score or '—'} | {c.year} | {cwe} | {desc} |")
    lines += ["", f"*NVD məlumatları əsasında Cvault ilə yaradılıb.*"]
    return "\n".join(lines)
