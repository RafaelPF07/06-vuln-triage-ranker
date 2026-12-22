"""Terminal table via rich. PLUMBING."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from vulnrank.models import Report
from vulnrank.output import clean, cvss_text, fix_target, summary_line

EXPLAINED = 3  # findings whose place is explained below the table


def _text(value: str, style: str = "") -> Text:
    return Text(clean(value), style=style)  # Text is not searched for rich markup


def render_table(report: Report, top: int | None = None, console: Console | None = None) -> None:
    console = console or Console()
    table = Table(
        title=_text(f"vulnrank: {report.project} ({report.ranking})"),
        box=None,
        pad_edge=False,
        collapse_padding=True,
    )
    # Sized to fit 80 columns; the other formats carry depth, percentile and the full fix advice.
    for col in ("#", "ID", "Package", "KEV", "EPSS", "CVSS", "Reach", "Score", "Fix"):
        table.add_column(col, overflow="fold")
    rows = report.findings[:top] if top else report.findings
    for sf in rows:
        f = sf.finding
        fix = fix_target(sf)
        cells = (
            str(sf.rank),
            f.advisory.id,
            f"{f.dependency.name}=={f.dependency.version}",
            "YES" if f.kev else "",
            f"{f.epss.epss:.3f}" if f.epss else "-",
            cvss_text(sf),
            f.reachability.status.value,
            f"{sf.score:.3f}",
            f">= {fix}" if fix else "none",
        )
        table.add_row(*(_text(c) for c in cells))
    if rows:
        console.print(table)
    console.print(_text(summary_line(report)))
    for sf in rows[:EXPLAINED]:
        if sf.context:
            console.print()
            console.print(_text(f"#{sf.rank} {sf.finding.advisory.id}", "bold"))
            for line in (*sf.context, *sf.explanation):
                console.print(_text(f"  {line}"))
    if any(sf.context for sf in rows):
        console.print()
        console.print(_text("--format markdown explains every finding and lists blind spots."))
    for w in report.warnings:
        console.print(_text(f"warning: {w}", "yellow"))
