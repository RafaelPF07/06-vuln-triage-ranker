"""Markdown report (for PR comments and job summaries). PLUMBING."""

from __future__ import annotations

import re

from vulnrank.models import Report
from vulnrank.output import clean, cvss_text, dep_text, epss_text, fix_hint, summary_line

_SPECIAL = re.compile(r"([\\`*\[\]|~]|(?<!\w)_|_(?!\w)|^[#+-])")


def _cell(text: str) -> str:
    """Text that renders as itself: no links, images, HTML, headings, tables or @mentions."""
    text = _SPECIAL.sub(r"\\\1", clean(text))
    return text.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@&#8203;")


def _code(text: str) -> str:
    return f"`{clean(text).replace('`', chr(39))}`"


def render_markdown(report: Report, top: int | None = None) -> str:
    rows = report.findings[:top] if top else report.findings
    lines = [
        f"# vulnrank report: {_cell(report.project)}",
        "",
        f"{summary_line(report)} Ranking: `{report.ranking}`. Generated: {report.generated_at}.",
        "",
    ]
    if report.warnings:
        lines += ["> **Warnings**", *[f"> - {_cell(w)}" for w in report.warnings], ""]
    if not rows:
        return "\n".join(lines) + "\n"
    lines += [
        "| # | ID | Package | KEV | EPSS | CVSS | Reachability | Score | Fix |",
        "|---|----|---------|-----|------|------|--------------|-------|-----|",
    ]
    for sf in rows:
        f = sf.finding
        lines.append(
            "| " + " | ".join(
                _cell(x)
                for x in (
                    str(sf.rank), f.advisory.id, dep_text(sf), "yes" if f.kev else "",
                    epss_text(sf), cvss_text(sf), f.reachability.status.value,
                    f"{sf.score:.3f}", fix_hint(sf),
                )
            ) + " |"
        )  # fmt: skip
    lines += ["", "## Why this order", ""]
    for sf in rows:
        f = sf.finding
        lines.append(
            f"**{sf.rank}. {f.advisory.id}** ({f.dependency.name}) {_cell(f.advisory.summary)}"
        )
        for e in sf.context:
            lines.append(f"- {_cell(e)}")
        for e in sf.explanation:
            lines.append(f"- {_cell(e)}")
        for p in f.reachability.paths[:1]:
            lines.append(f"- path: {_code(' -> '.join(p))}")
        for c in f.reachability.caveats:
            lines.append(f"- caveat: {_cell(c)}")
        lines.append("")
    return "\n".join(lines)
