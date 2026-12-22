"""Single-signal rankings the evaluation compares against: CVSS-only and EPSS-only. PLUMBING.

CVSS-only is what most SCA dashboards do by default: sort by base score, highest first.
EPSS-only is the stronger baseline: anyone can sort by EPSS without this tool.
In both, a missing value sorts last and ties are broken deterministically.
"""

from __future__ import annotations

from collections.abc import Sequence

from vulnrank.models import Finding, ScoredFinding


def rank_by_cvss(findings: Sequence[Finding]) -> list[ScoredFinding]:
    def key(f: Finding) -> tuple[float, str, str]:
        score = f.cvss_score
        return (-(score if score is not None else -1.0), f.advisory.id, f.dependency.key)

    ordered = sorted(findings, key=key)
    out: list[ScoredFinding] = []
    for i, f in enumerate(ordered, start=1):
        score = f.cvss_score if f.cvss_score is not None else 0.0
        out.append(
            ScoredFinding(
                finding=f,
                score=score,
                rank=i,
                explanation=[
                    f"CVSS {score:.1f}"
                    if f.cvss_score is not None
                    else "no CVSS score (sorted last)"
                ],
                components={"cvss": score},
            )
        )
    return out


def rank_by_epss(findings: Sequence[Finding]) -> list[ScoredFinding]:
    """EPSS probability, highest first; ties (and missing EPSS, sorted last) by CVSS."""

    def key(f: Finding) -> tuple[float, float, str, str]:
        epss = f.epss.epss if f.epss else -1.0
        cvss = f.cvss_score if f.cvss_score is not None else -1.0
        return -epss, -cvss, f.advisory.id, f.dependency.key

    out: list[ScoredFinding] = []
    for i, f in enumerate(sorted(findings, key=key), start=1):
        score = f.epss.epss if f.epss else 0.0
        text = f"EPSS {score:.4f}" if f.epss else "no EPSS score (sorted last)"
        out.append(ScoredFinding(f, score, i, [text], {"epss": score}))
    return out
