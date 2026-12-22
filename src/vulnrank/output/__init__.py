"""Report formatters: terminal table, Markdown, JSON, SARIF 2.1.0. PLUMBING.

Package names, versions, file names and advisory texts come from the scanned project and from
public databases. Every formatter passes them through clean() first.
"""

from __future__ import annotations

import unicodedata

from packaging.version import InvalidVersion, Version

from vulnrank.models import Report, ScoredFinding


def clean(text: str, keep_lines: bool = False) -> str:
    """Drop control and invisible formatting characters: terminal codes, bidi overrides."""
    out = []
    for ch in str(text):
        if ch in "\n\t" or ch == "\r":
            out.append(ch if keep_lines and ch == "\n" else " ")
        elif unicodedata.category(ch) not in ("Cc", "Cf", "Cs"):
            out.append(ch)
    return "".join(out)


def next_fix(fixes: tuple[str, ...], installed: str) -> str | None:
    """The lowest listed fix above the installed version. Django 4.0.1 with fixes 3.2.18, 4.0.10
    and 4.1.7 needs 4.0.10; listing all three would suggest a downgrade."""
    try:
        above = [f for f in fixes if Version(f) > Version(installed)]
        return min(above, key=Version, default=None)
    except InvalidVersion:
        return None


def fix_target(sf: ScoredFinding) -> str | None:
    adv = sf.finding.advisory
    return adv.upgrade_to or next_fix(adv.fixed_versions, sf.finding.dependency.version)


def fix_hint(sf: ScoredFinding) -> str:
    adv, dep = sf.finding.advisory, sf.finding.dependency
    if not adv.fixed_versions:
        return "no fix released"
    target = fix_target(sf)
    if target:
        return f"upgrade {dep.name} to >= {target}"
    return f"no fixed version above {dep.version} listed"


def summary_line(report: Report) -> str:
    """One sentence that cannot be read as "clean" when nothing was checked."""
    if not report.dependencies_scanned:
        return "Nothing was checked: no pinned dependencies were found."
    checked = f"{report.dependencies_scanned} pinned dependencies checked"
    if not report.findings:
        return f"No known vulnerabilities found in the {checked}."
    return f"{len(report.findings)} findings, {checked}."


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
