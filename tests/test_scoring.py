"""Property tests for the CORE scoring model (ADR-004).

The first tests check properties any sensible formula must have. The last ones pin the numbers
and missing-data rules that ADR-004 promises.
"""

from dataclasses import replace

import pytest

from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    EpssScore,
    Finding,
    KevEntry,
    Reachability,
    ReachabilityResult,
    Severity,
    SeverityKind,
    VulnerableSymbol,
)
from vulnrank.scoring import Weights, rank, score_finding

pytestmark = pytest.mark.core


def make(
    vid: str = "GHSA-aaaa-bbbb-cccc",
    cvss: float | None = 7.5,
    epss: float | None = 0.05,
    kev: bool = False,
    reach: Reachability = Reachability.IMPORTED,
    depth: int = 1,
) -> Finding:
    sev = (Severity(SeverityKind.CVSS_V3, "CVSS:3.1/...", cvss),) if cvss is not None else ()
    adv = Advisory(
        id=vid, aliases=("CVE-2020-0001",), package="pkg", severities=sev, fixed_versions=("2.0",)
    )
    dep = Dependency("pkg", "1.0", DepKind.DIRECT if depth == 1 else DepKind.TRANSITIVE, depth)
    return Finding(
        dependency=dep,
        advisory=adv,
        epss=EpssScore("CVE-2020-0001", epss, 0.5, "2026-10-20") if epss is not None else None,
        kev=KevEntry("CVE-2020-0001", "v", "p", "n", "2024-01-01", "2024-01-22", "Unknown")
        if kev
        else None,
        reachability=ReachabilityResult(reach),
    )


def s(f: Finding) -> float:
    return score_finding(f).score


def test_kev_beats_everything_else() -> None:
    low_kev = make(
        vid="GHSA-kkkk-kkkk-kkkk", cvss=4.0, epss=0.01, kev=True, reach=Reachability.NOT_IMPORTED
    )
    scary = make(vid="GHSA-ssss-ssss-ssss", cvss=10.0, epss=0.97, reach=Reachability.REACHABLE)
    assert rank([scary, low_kev])[0].finding is low_kev


def test_monotonic_in_epss() -> None:
    assert s(make(epss=0.5)) > s(make(epss=0.05))


def test_monotonic_in_cvss() -> None:
    assert s(make(cvss=9.8)) > s(make(cvss=5.0))


def test_reachability_order() -> None:
    r, i, n = (
        s(make(reach=x))
        for x in (Reachability.REACHABLE, Reachability.IMPORTED, Reachability.NOT_IMPORTED)
    )
    assert r > i > n


def test_not_imported_is_demoted_not_hidden() -> None:
    assert s(make(reach=Reachability.NOT_IMPORTED)) > 0


def test_unknown_reachability_not_treated_as_safe() -> None:
    assert s(make(reach=Reachability.UNKNOWN)) > s(make(reach=Reachability.NOT_IMPORTED))


def test_direct_above_transitive_all_else_equal() -> None:
    assert s(make(depth=1)) > s(make(depth=3))


def test_missing_data_handled() -> None:
    sf = score_finding(make(cvss=None, epss=None))
    assert sf.score > 0
    assert any("cvss" in e.lower() for e in sf.explanation)
    assert any("epss" in e.lower() for e in sf.explanation)


def test_explanation_and_components_filled() -> None:
    sf = score_finding(make(kev=True))
    assert sf.explanation and sf.components
    assert any("kev" in e.lower() for e in sf.explanation)


def test_rank_is_deterministic_and_numbered() -> None:
    fs = [make(vid=f"GHSA-{c * 4}-{c * 4}-{c * 4}") for c in "zyxw"]
    a = rank(fs)
    b = rank(list(reversed(fs)))
    assert [x.finding.advisory.id for x in a] == [x.finding.advisory.id for x in b]
    assert [x.rank for x in a] == [1, 2, 3, 4]


def test_does_not_mutate_input() -> None:
    f = make()
    before = replace(f)
    score_finding(f)
    assert f == before


def test_worked_example() -> None:
    # 0.05 * 0.75 * 0.7 (imported, no symbols) * 1.0 (direct)
    assert s(make()) == pytest.approx(0.05 * 0.75 * 0.7)


def test_known_symbols_without_a_path_rank_below_unknown_symbols() -> None:
    unknown, known = make(), make()
    known.advisory.symbols = (VulnerableSymbol("pkg.f"),)
    assert s(known) < s(unknown)
    # With symbol data a found path must still beat both.
    reached = make(reach=Reachability.REACHABLE)
    assert s(reached) > s(unknown)


def test_not_imported_says_less_about_a_transitive_dependency() -> None:
    not_imported = Reachability.NOT_IMPORTED
    imported = Reachability.IMPORTED
    demotion_direct = s(make(reach=not_imported)) / s(make(reach=imported))
    demotion_transitive = s(make(reach=not_imported, depth=2)) / s(make(reach=imported, depth=2))
    assert demotion_direct < demotion_transitive < 1


def test_github_label_used_when_there_is_no_vector() -> None:
    f = make(cvss=None)
    f.advisory.severities = (Severity(SeverityKind.GHSA_LABEL, None, None, "CRITICAL"),)
    sf = score_finding(f)
    assert sf.components["impact"] == 0.95
    assert any("CRITICAL" in e for e in sf.explanation)


def test_missing_values_use_the_documented_defaults() -> None:
    c = score_finding(make(cvss=None, epss=None)).components
    assert (c["p_exploit"], c["impact"]) == (0.01, 0.7)


def test_unknown_depth_sits_between_direct_and_transitive() -> None:
    f = make()
    f.dependency = Dependency("pkg", "1.0")
    assert s(make(depth=2)) < s(f) < s(make(depth=1))


def test_reachable_explanation_shows_the_path() -> None:
    f = make(reach=Reachability.REACHABLE)
    f.reachability.paths = [["app.main", "pkg.f"]]
    assert any("app.main -> pkg.f" in e for e in score_finding(f).explanation)


def test_kev_tier_can_be_switched_off() -> None:
    kev = make(cvss=1.0, kev=True, reach=Reachability.NOT_IMPORTED)
    scary = make(vid="GHSA-ssss-ssss-ssss", cvss=10.0, epss=0.97, reach=Reachability.REACHABLE)
    assert rank([scary, kev])[0].finding is kev
    assert rank([scary, kev], Weights(kev_first=False))[0].finding is scary
