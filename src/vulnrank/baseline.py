"""Naive CVSS-only ranking: the baseline the evaluation compares against. PLUMBING.

This is what most SCA dashboards do by default: sort by CVSS base score, highest first.
Missing CVSS sorts last. Ties broken by advisory ID then package for determinism.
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
