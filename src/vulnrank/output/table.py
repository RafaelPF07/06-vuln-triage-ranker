"""Terminal table via rich. PLUMBING."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from vulnrank.models import Report
from vulnrank.output import cvss_text, dep_text, epss_text, fix_hint


def render_table(report: Report, top: int | None = None, console: Console | None = None) -> None:
    console = console or Console()
    table = Table(title=f"vulnrank: {report.project} ({report.ranking})", show_lines=False)
    for col in ("#", "ID", "Package", "KEV", "EPSS", "CVSS", "Reach", "Score", "Fix"):
        table.add_column(col, overflow="fold")
    for sf in report.findings[:top] if top else report.findings:
        f = sf.finding
        table.add_row(
            str(sf.rank),
            f.advisory.id,
            dep_text(sf),
            "YES" if f.kev else "",
            epss_text(sf),
            cvss_text(sf),
            f.reachability.status.value,
            f"{sf.score:.3f}",
            fix_hint(sf),
        )
    console.print(table)
    console.print(f"{len(report.findings)} findings in {report.dependencies_scanned} dependencies")
    for w in report.warnings:
        console.print(f"[yellow]warning:[/yellow] {w}")
