"""Terminal table via rich. PLUMBING."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from vulnrank.models import Report
from vulnrank.output import clean, cvss_text, dep_text, epss_text, fix_hint, summary_line

EXPLAINED = 3  # findings whose place is explained below the table


def _text(value: str, style: str = "") -> Text:
    return Text(clean(value), style=style)  # Text is not searched for rich markup


def render_table(report: Report, top: int | None = None, console: Console | None = None) -> None:
    console = console or Console()
    table = Table(title=_text(f"vulnrank: {report.project} ({report.ranking})"), show_lines=False)
    for col in ("#", "ID", "Package", "KEV", "EPSS", "CVSS", "Reach", "Score", "Fix"):
        table.add_column(col, overflow="fold")
    rows = report.findings[:top] if top else report.findings
    for sf in rows:
        f = sf.finding
        cells = (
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
        table.add_row(*(_text(c) for c in cells))
    if rows:
        console.print(table)
    console.print(_text(summary_line(report)))
    for sf in rows[:EXPLAINED]:
        if sf.context:
            console.print(_text(f"\n#{sf.rank} {sf.finding.advisory.id}", "bold"))
            for line in (*sf.context, *sf.explanation):
                console.print(_text(f"  {line}"))
    if any(sf.context for sf in rows):
        console.print(_text("\n--format markdown explains every finding and lists blind spots."))
    for w in report.warnings:
        console.print(_text(f"warning: {w}", "yellow"))
