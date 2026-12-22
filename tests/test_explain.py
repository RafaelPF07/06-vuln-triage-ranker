"""The comparison sentences of explain.py, checked against an actual re-ranking."""

from __future__ import annotations

import copy
import gzip
import re
from pathlib import Path

import pytest

from vulnrank.explain import add_context
from vulnrank.models import (
    Advisory,
    Dependency,
    DepKind,
    EpssScore,
    Finding,
    KevEntry,
    Reachability,
    ReachabilityResult,
    ScoredFinding,
    Severity,
    SeverityKind,
)
from vulnrank.pipeline import Clients, _advisories_for
from vulnrank.scoring import rank


def finding(
    name: str, epss: float, cvss: float, status: Reachability, kev: bool = False
) -> Finding:
    cve = f"CVE-2020-{name}"
    return Finding(
        Dependency(name, "1.0", DepKind.DIRECT, 1),
        Advisory(cve, (), name, severities=(Severity(SeverityKind.CVSS_V3, None, cvss),)),
        EpssScore(cve, epss, 0.5, "2024-01-01"),
        KevEntry(cve, "", "", "", "2023-01-01", "", "") if kev else None,
        ReachabilityResult(status),
    )


FINDINGS = [
    finding("1001", 0.001, 5.0, Reachability.NOT_IMPORTED, kev=True),
    finding("1002", 0.300, 9.8, Reachability.IMPORTED),
    finding("1003", 0.700, 7.5, Reachability.NOT_IMPORTED),
    finding("1004", 0.200, 6.1, Reachability.REACHABLE),
    finding("1005", 0.010, 9.1, Reachability.NOT_IMPORTED),
]


def ranked() -> list[ScoredFinding]:
    out = rank(FINDINGS)
    add_context(out)
    return out


def test_ratio_of_scores_is_the_product_of_the_factor_ratios() -> None:
    for sf, following in zip(ranked()[1:], ranked()[2:], strict=False):
        sentence = sf.context[1]
        product = 1.0
        for ratio in re.findall(r" x([\d.e+-]+)[,.]", sentence):
            product *= float(ratio)
        assert product == pytest.approx(sf.score / following.score, rel=0.08), sentence


def test_kev_is_named_as_the_reason() -> None:
    first = ranked()[0]
    assert first.finding.kev is not None
    assert "KEV entries come first" in first.context[1]


def test_what_if_reachable_matches_a_real_reranking() -> None:
    checked = 0
    for sf in ranked():
        if sf.finding.reachability.status is Reachability.REACHABLE:
            assert not any("reachability" in c and "place" in c for c in sf.context)
            continue
        changed = copy.deepcopy(FINDINGS)
        target = next(f for f in changed if f.advisory.id == sf.finding.advisory.id)
        target.reachability.status = Reachability.REACHABLE
        place = next(s.rank for s in rank(changed) if s.finding is target)
        said = re.search(r"belongs at #(\d+)", sf.context[-1])
        assert (int(said.group(1)) if said else sf.rank) == place
        checked += 1
    assert checked == 4


def test_equal_scores_are_called_a_tie() -> None:
    twins = rank([finding(n, 0.1, 5.0, Reachability.REACHABLE) for n in ("1001", "1002")])
    add_context(twins)
    assert "means nothing" in twins[0].context[1]


def test_upgrade_target_satisfies_every_record_of_the_flaw(clients: Clients) -> None:
    # Two records of one flaw that disagree: the higher fix is the safe answer.
    def record(vid: str, fixed: str, other: str) -> dict[str, object]:
        events = [{"introduced": "0"}, {"fixed": fixed}]
        package = {"name": "p", "ecosystem": "PyPI"}
        affected = {"package": package, "ranges": [{"type": "ECOSYSTEM", "events": events}]}
        return {"id": vid, "aliases": [other], "affected": [affected]}

    clients.osv.cache.set("osv-vuln", "A-1", record("A-1", "2.0", "B-1"))
    clients.osv.cache.set("osv-vuln", "B-1", record("B-1", "2.1", "A-1"))
    (advisory,) = _advisories_for(Dependency("p", "1.0"), ["A-1", "B-1"], clients.osv)
    assert advisory.upgrade_to == "2.1"


def test_misnamed_epss_file_is_refused(clients: Clients, tmp_path: Path) -> None:
    text = "#model_version:v1,score_date:2024-06-01T00:00:00+0000\ncve,epss,percentile\nCVE-1-1,0.5,0.9\n"
    (tmp_path / "epss_scores-2024-01-01.csv.gz").write_bytes(gzip.compress(text.encode()))
    clients.epss.csv_dir = tmp_path
    with pytest.raises(ValueError, match="holds scores of 2024-06-01"):
        clients.epss.get_scores(["CVE-1-1"], date="2024-01-01")
