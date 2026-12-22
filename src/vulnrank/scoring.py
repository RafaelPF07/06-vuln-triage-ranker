"""Priority scoring and ranking. CORE -- Rafael writes this. Claude: explain, review, test; do not implement.

The formula is the most interview-relevant part of the project. It must be:
  * documented here AND in docs/DECISIONS.md with a justification for every term,
  * explainable per finding (ScoredFinding.explanation lists each factor in plain English),
  * monotonic: more evidence of risk never lowers the score (tests/test_scoring.py checks this),
  * calibrated enough that the evaluation can compare it to plain CVSS.

Inputs available on a Finding:
  KEV (bool + date added)            -- confirmed exploitation in the wild
  EPSS probability and percentile    -- P(exploitation activity in next 30 days)
  CVSS base score 0-10 (may be None) -- technical severity, ignores your context
  reachability verdict                -- REACHABLE / IMPORTED / NOT_IMPORTED / UNKNOWN
  dependency depth                    -- 1 = direct, 2+ = transitive, 0 = unknown
  fix available (advisory.fixed_versions non-empty) -- affects "can I act now", not risk

A shape worth considering (one option, not the answer -- design and defend your own):
  tier  = 0 if KEV else 1                                    (KEV always sorts first)
  risk  = p_exploit * impact * reach_factor * depth_factor
  where p_exploit    = EPSS (with a floor for CVEs EPSS has not scored yet)
        impact       = CVSS / 10 (with a default when CVSS is missing)
        reach_factor = e.g. 1.0 reachable, 0.5 imported, 0.2 not imported, 0.6 unknown
        depth_factor = e.g. 1.0 direct, 0.8 transitive
  sort by (tier, -risk), tie-break on ID for determinism.
Questions to answer before coding: Why multiply rather than add? Should NOT_IMPORTED ever be
0? (No: static analysis has blind spots; never hide a finding, only demote it.) Is EPSS
percentile or probability the better input, and why does that change the ranking at the top?
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from vulnrank.models import Finding, ScoredFinding


@dataclass(frozen=True, slots=True)
class Weights:
    """Tunable parameters of the formula. The defaults are placeholders: justify or change
    each one in docs/DECISIONS.md, and never tune them on the evaluation set you report on."""

    reach_reachable: float = 1.0
    reach_imported: float = 0.5
    reach_not_imported: float = 0.2
    reach_unknown: float = 0.6
    depth_direct: float = 1.0
    depth_transitive: float = 0.8
    epss_floor: float = 0.001  # used when EPSS has no score for the CVE
    cvss_default: float = 5.0  # used when no CVSS vector is available
    kev_first: bool = True


DEFAULT_WEIGHTS = Weights()


def score_finding(finding: Finding, weights: Weights = DEFAULT_WEIGHTS) -> ScoredFinding:
    """Score one finding and build its plain-English explanation."""
    raise NotImplementedError(
        "Rafael: compute each factor, store them in ScoredFinding.components, append one "
        "explanation line per factor, return ScoredFinding(finding, score, ...)."
    )


def rank(findings: Sequence[Finding], weights: Weights = DEFAULT_WEIGHTS) -> list[ScoredFinding]:
    """Score all findings and return them sorted highest priority first, with rank = 1..n.

    Must be deterministic: equal scores are ordered by advisory ID then package name.
    """
    raise NotImplementedError(
        "Rafael: score each finding, sort by your key (KEV tier first if weights.kev_first), "
        "assign rank starting at 1."
    )
