"""Report formatters: terminal table, Markdown, JSON, SARIF 2.1.0. PLUMBING."""

from __future__ import annotations

from vulnrank.models import ScoredFinding


def fix_hint(sf: ScoredFinding) -> str:
    fixes = sf.finding.advisory.fixed_versions
    if not fixes:
        return "no fix released"
    return (
        f"upgrade {sf.finding.dependency.name} to >= {fixes[0]}"
        if len(fixes) == 1
        else (f"upgrade {sf.finding.dependency.name} to one of {', '.join(fixes)}")
    )


def epss_text(sf: ScoredFinding) -> str:
    e = sf.finding.epss
    return f"{e.epss:.3f} (p{e.percentile * 100:.0f})" if e else "-"


def cvss_text(sf: ScoredFinding) -> str:
    s = sf.finding.cvss_score
    return f"{s:.1f}" if s is not None else "-"


def dep_text(sf: ScoredFinding) -> str:
    d = sf.finding.dependency
    kind = (
        d.kind.value
        if d.depth == 0
        else ("direct" if d.depth == 1 else f"transitive (depth {d.depth})")
    )
    return f"{d.name}=={d.version} [{kind}]"
