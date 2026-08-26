"""Terminal və Markdown hesabatları."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .model import CVE
from .store import Collection

console = Console()

PRIO_COLOR = {
    "TƏCİLİ": "bold white on red",
    "YÜKSƏK": "bold red",
    "ORTA": "yellow",
    "AŞAĞI": "dim",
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
    return Text(f"{cve.severity or '—':8s}", style=SEV_COLOR.get(cve.severity, "dim"))


def cve_table(cves: list[CVE], title: str = "", enriched: bool = False) -> Table:
    t = Table(title=title or None, box=None, header_style="bold", pad_edge=False)
    t.add_column("CVE", style="cyan", no_wrap=True)
    if enriched:
        t.add_column("Prioritet", justify="right")
        t.add_column("KEV")
        t.add_column("EPSS", justify="right")
    t.add_column("Ciddilik")
    t.add_column("Bal", justify="right")
    t.add_column("İl", style="dim")
    t.add_column("Təsvir", overflow="ellipsis", max_width=48 if enriched else 64)
    for c in cves:
        row = [c.id]
        if enriched:
            prio = Text(f"{c.priority} {c.priority_label}",
                        style=PRIO_COLOR.get(c.priority_label, "dim"))
            kev = Text("● istismar" if c.kev else "—",
                       style="bold red" if c.kev else "dim")
            if c.kev_ransomware:
                kev = Text("● ransomware", style="bold white on red")
            epss = Text(f"{c.epss*100:.0f}%" if c.epss else "—",
                        style="red" if c.epss > 0.5 else "dim")
            row += [prio, kev, epss]
        row += [sev_text(c), f"{c.score:.1f}" if c.score else "—", c.year, c.description]
        t.add_row(*row)
    return t


def show_cve(cve: CVE) -> None:
    body = Table.grid(padding=(0, 2))
    body.add_column(style="dim", justify="right")
    body.add_column()
    prio = Text(f"{cve.priority}  {cve.priority_label}", style=PRIO_COLOR.get(cve.priority_label, "dim"))
    body.add_row("Prioritet", prio)
    body.add_row("Ciddilik", sev_text(cve) + Text(f"  {cve.score}  (CVSS {cve.cvss_version})"))
    if cve.kev:
        kev_txt = Text("BƏLİ — CISA istismar siyahısında", style="bold red")
        if cve.kev_ransomware:
            kev_txt.append("  · ransomware kampaniyalarında", style="bold white on red")
        if cve.kev_due:
            kev_txt.append(f"  · yamaq son tarixi: {cve.kev_due}", style="dim")
        body.add_row("İstismar (KEV)", kev_txt)
    if cve.epss:
        body.add_row("EPSS ehtimalı", Text(f"{cve.epss*100:.1f}%  (bütün CVE-lərin {cve.epss_percentile*100:.0f}%-dən yuxarı)",
                                           style="red" if cve.epss > 0.5 else "yellow"))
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


def triage_summary(col: Collection) -> None:
    """Professional triaj başlığı: nə qədəri təcili müdaxilə tələb edir."""
    cves = list(col.cves.values())
    if not any(c.kev or c.epss for c in cves):
        return
    tecili = [c for c in cves if c.priority >= 95]
    yuksek = [c for c in cves if 70 <= c.priority < 95]
    ransomware = [c for c in cves if c.kev_ransomware]

    line = Text()
    line.append("  Triaj:  ", style="bold")
    if tecili:
        line.append(f"{len(tecili)} TƏCİLİ", style="bold white on red")
        line.append("  (real istismar olunur — dərhal yamaq)\n", style="dim")
    else:
        line.append("təcili boşluq yoxdur\n", style="green")
    if ransomware:
        line.append("          ", style="")
        line.append(f"{len(ransomware)} ransomware kampaniyalarında istifadə olunur\n", style="red")
    if yuksek:
        line.append("          ", style="")
        line.append(f"{len(yuksek)} yüksək prioritet (istismar ehtimalı böyük)\n", style="yellow")
    console.print(Panel(line, border_style="red" if tecili else "green",
                        title="[bold]İlk növbədə düzəlt", padding=(0, 1)))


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
    enriched = any(c.epss or c.kev for c in col.cves.values())
    kev_count = sum(1 for c in col.cves.values() if c.kev)
    if enriched:
        lines += [f"**Real istismar olunan (KEV): {kev_count}**", ""]
        lines += ["| Prioritet | CVE | KEV | EPSS | Ciddilik | İl | Təsvir |",
                  "|---|---|---|---|---|---|---|"]
        rows = sorted(col.all(), key=lambda c: -c.priority)
        for c in rows:
            desc = c.description.replace("|", "\\|")[:90]
            link = f"[{c.id}](https://nvd.nist.gov/vuln/detail/{c.id})"
            kev = "ransomware" if c.kev_ransomware else ("bəli" if c.kev else "—")
            epss = f"{c.epss*100:.0f}%" if c.epss else "—"
            lines.append(f"| **{c.priority} {c.priority_label}** | {link} | {kev} | {epss} "
                         f"| {c.severity or '—'} | {c.year} | {desc} |")
    else:
        lines += ["| CVE | Ciddilik | Bal | İl | CWE | Təsvir |",
                  "|---|---|---|---|---|---|"]
        for c in col.all():
            cwe = ", ".join(c.cwes[:2])
            desc = c.description.replace("|", "\\|")[:110]
            link = f"[{c.id}](https://nvd.nist.gov/vuln/detail/{c.id})"
            lines.append(f"| {link} | {c.severity or '—'} | {c.score or '—'} | {c.year} | {cwe} | {desc} |")
    lines += ["", f"*NVD məlumatları əsasında Cvault ilə yaradılıb.*"]
    return "\n".join(lines)
