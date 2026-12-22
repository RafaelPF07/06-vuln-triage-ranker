"""Markdown report (for PR comments and job summaries). PLUMBING."""

from __future__ import annotations

from vulnrank.models import Report
from vulnrank.output import cvss_text, dep_text, epss_text, fix_hint


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: Report, top: int | None = None) -> str:
    rows = report.findings[:top] if top else report.findings
    lines = [
        f"# vulnrank report: {report.project}",
        "",
        f"Ranking: `{report.ranking}` | findings: {len(report.findings)} | "
        f"dependencies scanned: {report.dependencies_scanned} | generated: {report.generated_at}",
        "",
    ]
    if report.warnings:
        lines += ["> **Warnings**", *[f"> - {_cell(w)}" for w in report.warnings], ""]
    if not rows:
        lines.append("No known vulnerabilities found.")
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
        for e in sf.explanation:
            lines.append(f"- {_cell(e)}")
        for p in f.reachability.paths[:1]:
            lines.append(f"- path: `{' -> '.join(p)}`")
        for c in f.reachability.caveats:
            lines.append(f"- caveat: {_cell(c)}")
        lines.append("")
    return "\n".join(lines)
