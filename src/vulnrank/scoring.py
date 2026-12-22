"""Priority scoring and ranking. CORE (written by Claude at Rafael's request, see ADR-007).

    tier  = 0 if the CVE is in CISA KEV, else 1            KEV always sorts first
    risk  = p_exploit * impact * reach_factor * depth_factor
    order = (tier, -risk, advisory id, package)

    p_exploit     EPSS probability; 1.0 if in KEV; an explicit default if EPSS has no score
    impact        CVSS base score / 10; the GHSA label or an explicit default if there is none
    reach_factor  how much the static analysis says about this code using the flaw
    depth_factor  a transitive dependency exposes fewer of its features

It is an expected-risk product: a probability, times a severity, times two discounts for how
likely the flaw applies to this project. docs/DECISIONS.md ADR-004 justifies each term and value.
The weights were fixed from first principles, before the evaluation corpus was scanned.

`ScoredFinding.score` is the risk only. A KEV finding can therefore have a lower score than the
finding below it; the explanation says that KEV put it on top.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from vulnrank.models import DepKind, Finding, Reachability, ScoredFinding, SeverityKind


@dataclass(frozen=True, slots=True)
class Weights:
    """Parameters of the formula, justified in ADR-004. Never tune them on the evaluation set."""

    reach_reachable: float = 1.0
    reach_imported: float = 0.7  # imported, vulnerable symbols unknown
    reach_unknown: float = 0.6
    reach_not_imported_indirect: float = 0.5  # transitive or unknown depth: expected, says little
    reach_symbol_not_reached: float = 0.3  # imported, symbols known, no path found
    reach_not_imported: float = 0.2  # direct dependency the code never imports
    depth_direct: float = 1.0
    depth_unknown: float = 0.9
    depth_transitive: float = 0.8
    epss_default: float = 0.01  # EPSS has no score (no CVE, or too new)
    cvss_default: float = 7.0  # no CVSS vector and no GHSA severity label
    kev_first: bool = True


DEFAULT_WEIGHTS = Weights()

# Midpoints of the CVSS rating bands, for advisories that carry only a GitHub label.
_LABEL_SCORE = {"LOW": 2.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.5}


def _exploit(finding: Finding, w: Weights) -> tuple[float, str]:
    epss = finding.epss
    if epss is not None:
        text = f"EPSS {epss.epss:.4f} (percentile {epss.percentile:.0%}, {epss.date})"
    else:
        text = f"EPSS has no score: assumed {w.epss_default:g}, not zero"
    if finding.kev is not None:
        text = f"KEV: known exploited, listed {finding.kev.date_added}, so p(exploit) = 1; {text}"
        return 1.0, text
    return (epss.epss if epss is not None else w.epss_default), text


def _impact(finding: Finding, w: Weights) -> tuple[float, str]:
    best = finding.advisory.best_cvss()
    if best is not None and best.base_score is not None:
        return best.base_score / 10, f"CVSS {best.base_score:.1f} ({best.kind.value})"
    for severity in finding.advisory.severities:
        label = (severity.label or "").upper()
        if severity.kind is SeverityKind.GHSA_LABEL and label in _LABEL_SCORE:
            score = _LABEL_SCORE[label]
            return score / 10, f"no CVSS vector: {score} assumed from GitHub label {label}"
    return w.cvss_default / 10, f"no CVSS score: assumed {w.cvss_default}"


def _reach(finding: Finding, w: Weights) -> tuple[float, str]:
    status = finding.reachability.status
    if status is Reachability.REACHABLE:
        path = finding.reachability.paths
        via = f" via {' -> '.join(path[0])}" if path else ""
        return w.reach_reachable, f"reachable{via}"
    if status is Reachability.IMPORTED:
        if finding.advisory.symbols:
            return (
                w.reach_symbol_not_reached,
                "imported, no path to the vulnerable symbol found (not proof of safety)",
            )
        return w.reach_imported, "imported; the vulnerable functions are not known"
    if status is Reachability.NOT_IMPORTED:
        if finding.dependency.kind is DepKind.DIRECT:
            return (
                w.reach_not_imported,
                "direct dependency, never imported here (not proof of safety)",
            )
        return (
            w.reach_not_imported_indirect,
            "not imported here, which is expected for an indirect dependency and says little",
        )
    return w.reach_unknown, "reachability unknown"


def _depth(finding: Finding, w: Weights) -> tuple[float, str]:
    dep = finding.dependency
    if dep.kind is DepKind.DIRECT:
        return w.depth_direct, "direct dependency"
    if dep.kind is DepKind.TRANSITIVE:
        return w.depth_transitive, f"transitive dependency (depth {dep.depth or 'unknown'})"
    return w.depth_unknown, "direct or transitive: unknown"


def score_finding(finding: Finding, weights: Weights = DEFAULT_WEIGHTS) -> ScoredFinding:
    """Score one finding and build its plain-English explanation. rank is left at 0."""
    terms = {
        "p_exploit": _exploit(finding, weights),
        "impact": _impact(finding, weights),
        "reach_factor": _reach(finding, weights),
        "depth_factor": _depth(finding, weights),
    }
    score = 1.0
    for value, _ in terms.values():
        score *= value
    components = {name: value for name, (value, _) in terms.items()}
    components["kev"] = float(finding.kev is not None)
    explanation = [f"{text} [x{value:.3g}]" for value, text in terms.values()]
    return ScoredFinding(finding, score, explanation=explanation, components=components)


def rank(findings: Sequence[Finding], weights: Weights = DEFAULT_WEIGHTS) -> list[ScoredFinding]:
    """Score all findings and return them highest priority first, with rank = 1..n.

    Deterministic: ties are ordered by advisory ID, then package, then version.
    """

    def key(sf: ScoredFinding) -> tuple[int, float, str, str, str]:
        f = sf.finding
        tier = 0 if weights.kev_first and f.kev is not None else 1
        return tier, -sf.score, f.advisory.id, f.dependency.key, f.dependency.version

    ranked = sorted((score_finding(f, weights) for f in findings), key=key)
    for position, sf in enumerate(ranked, start=1):
        sf.rank = position
    return ranked
