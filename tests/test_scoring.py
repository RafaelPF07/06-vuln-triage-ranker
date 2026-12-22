"""Property tests for the CORE scoring model. xfail until Rafael implements scoring.py.

These test properties any sensible formula must have, not specific numbers, so Rafael keeps
full freedom over the formula itself.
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
)
from vulnrank.scoring import rank, score_finding

pytestmark = [pytest.mark.core, pytest.mark.xfail(reason="core: not implemented yet", strict=False)]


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
