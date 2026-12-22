"""Why a finding sits where it does, compared with the rest of the list. PLUMBING.

scoring.py explains a score one factor at a time. This module answers the three questions a
reader asks next, using only numbers scoring.py already produced:

  1. Where would the usual orders put it?   Its place by CVSS alone and by EPSS alone.
  2. Why is it above the next one?          The score is a product, so the ratio of two scores is
                                            the product of the ratios of their factors.
  3. What if the static analysis is wrong?  Its place if a path to the flaw did exist.
"""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Sequence

from vulnrank.baseline import rank_by_cvss, rank_by_epss
from vulnrank.models import ScoredFinding
from vulnrank.scoring import DEFAULT_WEIGHTS

_FACTORS = {
    "p_exploit": "exploit probability",
    "impact": "severity",
    "reach_factor": "reachability",
    "depth_factor": "dependency depth",
}


def _place(sf: ScoredFinding, score: float) -> tuple[bool, float]:
    return not sf.components["kev"], -score


def _versus_next(sf: ScoredFinding, following: ScoredFinding) -> str:
    if sf.components["kev"] > following.components["kev"]:
        return f"Above #{following.rank} because KEV entries come first, whatever the score."
    if sf.score <= 0 or following.score <= 0 or abs(sf.score / following.score - 1) < 1e-9:
        return f"Same score as #{following.rank}: the order of the two is by ID and means nothing."
    ratios = {
        text: sf.components[name] / following.components[name] for name, text in _FACTORS.items()
    }
    parts = [f"{text} x{r:.2g}" for text, r in ratios.items() if f"{r:.2g}" != "1"]
    return (
        f"Score is {sf.score / following.score:.2g} times that of #{following.rank}: "
        f"{', '.join(parts)}."
    )


def add_context(ranked: Sequence[ScoredFinding]) -> None:
    """Fill ScoredFinding.context. `ranked` must be the output of scoring.rank."""
    findings = [sf.finding for sf in ranked]
    by_cvss = {id(s.finding): s.rank for s in rank_by_cvss(findings)}
    by_epss = {id(s.finding): s.rank for s in rank_by_epss(findings)}
    places = [_place(sf, sf.score) for sf in ranked]
    for i, sf in enumerate(ranked):
        key = id(sf.finding)
        sf.context = [
            f"Place {sf.rank} of {len(ranked)}; by CVSS alone #{by_cvss[key]}, "
            f"by EPSS alone #{by_epss[key]}."
        ]
        if i + 1 < len(ranked):
            sf.context.append(_versus_next(sf, ranked[i + 1]))
        reach = sf.components["reach_factor"]
        if reach < DEFAULT_WEIGHTS.reach_reachable:
            score = sf.score / reach * DEFAULT_WEIGHTS.reach_reachable
            place = bisect_left(places, _place(sf, score)) + 1
            sf.context.append(
                f"If the vulnerable code can run after all, it belongs at #{place}."
                if place < sf.rank
                else "The reachability verdict does not change its place."
            )
