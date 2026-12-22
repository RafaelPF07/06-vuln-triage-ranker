"""EXPLORATORY checks, written after the headline result was known. Not used to change anything.

1. Leave one CVE out: the bootstrap resamples repos, but the same CVE is the positive in several
   repos, so the interval understates the uncertainty. This shows how much one CVE decides.
2. Ablation: which part of the score helps or hurts, by switching one part off.
Lagged scenario, findings known at as_of. Mean findings to read per repo until every positive is
found (effort100), over repos with a positive. Lower is better.
Writes eval/exploratory.json. Usage: uv run python scripts/exploratory.py
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from eval_data import Item, load_items

from vulnrank.baseline import rank_by_cvss, rank_by_epss
from vulnrank.evaluation.metrics import effort_to_cover
from vulnrank.models import Finding, ScoredFinding
from vulnrank.scoring import DEFAULT_WEIGHTS, Weights, rank

NO_REACH = replace(
    DEFAULT_WEIGHTS,
    reach_reachable=1.0,
    reach_imported=1.0,
    reach_unknown=1.0,
    reach_not_imported_indirect=1.0,
    reach_symbol_not_reached=1.0,
    reach_not_imported=1.0,
)
NO_DEPTH = replace(DEFAULT_WEIGHTS, depth_direct=1.0, depth_unknown=1.0, depth_transitive=1.0)
Ranker = Callable[[Sequence[Finding]], list[ScoredFinding]]


def with_weights(weights: Weights) -> Ranker:
    return lambda findings: rank(findings, weights)


RANKERS: dict[str, Ranker] = {
    "vulnrank": rank,
    "cvss": rank_by_cvss,
    "epss": rank_by_epss,
    "vulnrank without reachability": with_weights(NO_REACH),
    "vulnrank without depth": with_weights(NO_DEPTH),
    "vulnrank without KEV tier": with_weights(replace(DEFAULT_WEIGHTS, kev_first=False)),
}


def mean_effort(groups: dict[str, list[Item]], ranker: Ranker, label: str, skip: str = "") -> Any:
    efforts = []
    for items in groups.values():
        keys = {id(i.finding): i.key for i in items}
        relevant = {i.key for i in items if i.labels[label] and i.finding.advisory.id != skip}
        if relevant:
            ordered = [keys[id(s.finding)] for s in ranker([i.finding for i in items])]
            efforts.append(effort_to_cover(ordered, relevant))
    return [round(sum(efforts) / len(efforts), 3), len(efforts)] if efforts else None


def main() -> None:
    items, _ = load_items("lagged")
    groups: dict[str, list[Item]] = {}
    for item in items:
        if item.known:
            groups.setdefault(item.repo, []).append(item)
    out: dict[str, Any] = {}
    for label in ("L2", "L3"):
        positives = sorted(
            {i.finding.advisory.id for g in groups.values() for i in g if i.labels[label]}
        )
        for name, ranker in RANKERS.items():
            row = {"all": mean_effort(groups, ranker, label)}
            for advisory in positives:
                row[f"without {advisory}"] = mean_effort(groups, ranker, label, advisory)
            out.setdefault(label, {})[name] = row
            print(label, name, row)
    Path("eval/exploratory.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
