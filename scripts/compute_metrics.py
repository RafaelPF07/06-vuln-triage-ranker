"""Evaluation results: vulnrank against CVSS-only, EPSS-only and random order (ADR-006).

Reads data/processed/eval/*.json (from `vulnrank eval`) and the dated EPSS and KEV files.
Writes eval/results.json (aggregates only; repos are numbered, not named).
Usage: uv run python scripts/compute_metrics.py
"""

from __future__ import annotations

import json
import math
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import numpy as np
from eval_data import LABELS, SCENARIOS, Item, load_items

from vulnrank.baseline import rank_by_cvss, rank_by_epss
from vulnrank.evaluation.metrics import (
    effort_to_cover,
    expected_effort_random,
    expected_ndcg_random,
    kendall_tau,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
)
from vulnrank.models import Finding, ScoredFinding
from vulnrank.scoring import rank

RESAMPLES = 10_000
SEED = 20240301
RANKERS: dict[str, Callable[[Sequence[Finding]], list[ScoredFinding]]] = {
    "vulnrank": rank,
    "cvss": rank_by_cvss,
    "epss": rank_by_epss,
}
METRICS = (
    "effort100", "effort80", "share100", "share80", "p@5", "p@10", "r@5", "r@10", "ndcg@10",
)  # fmt: skip


def order(items: Sequence[Item], ranker: str) -> list[Item]:
    by_finding = {id(i.finding): i for i in items}
    return [by_finding[id(sf.finding)] for sf in RANKERS[ranker]([i.finding for i in items])]


def list_metrics(keys: Sequence[str], relevant: set[str]) -> dict[str, float]:
    gains = dict.fromkeys(relevant, 1.0)
    e100, e80 = effort_to_cover(keys, relevant), effort_to_cover(keys, relevant, 0.8)
    return {
        "effort100": e100,
        "effort80": e80,
        "share100": e100 / len(keys),
        "share80": e80 / len(keys),
        "p@5": precision_at_k(keys, relevant, 5),
        "p@10": precision_at_k(keys, relevant, 10),
        "r@5": recall_at_k(keys, relevant, 5),
        "r@10": recall_at_k(keys, relevant, 10),
        "ndcg@10": ndcg_at_k(keys, gains, 10),
    }


def random_metrics(n: int, r: int) -> dict[str, float]:
    e100, e80 = expected_effort_random(n, r), expected_effort_random(n, r, 0.8)
    return {
        "effort100": e100,
        "effort80": e80,
        "share100": e100 / n,
        "share80": e80 / n,
        "p@5": r / n * min(5, n) / 5,
        "p@10": r / n * min(10, n) / 10,
        "r@5": min(5, n) / n,
        "r@10": min(10, n) / n,
        "ndcg@10": expected_ndcg_random(n, r, 10),
    }


def interval(samples: np.ndarray) -> list[float]:
    samples = samples[~np.isnan(samples)]
    return [round(float(x), 4) for x in np.percentile(samples, [2.5, 97.5])]


def per_repo(groups: dict[str, list[Item]], label: str, draws: np.ndarray) -> dict[str, Any]:
    """Average over repos that have at least one positive, with bootstrap intervals."""
    names = [r for r, items in groups.items() if any(i.labels[label] for i in items)]
    if not names:
        return {"repos_with_positives": 0}
    table: dict[str, np.ndarray] = {}
    for ranker in (*RANKERS, "random"):
        rows = []
        for repo in names:
            items = groups[repo]
            relevant = {i.key for i in items if i.labels[label]}
            row = (
                random_metrics(len(items), len(relevant))
                if ranker == "random"
                else list_metrics([i.key for i in order(items, ranker)], relevant)
            )
            rows.append([row[m] for m in METRICS])
        table[ranker] = np.array(rows, dtype=float)
    pick = draws[:, : len(names)] % len(names)
    out: dict[str, Any] = {"repos_with_positives": len(names), "mean": {}, "difference": {}}
    for ranker, values in table.items():
        boot = values[pick].mean(axis=1)
        out["mean"][ranker] = {
            m: [round(float(values[:, j].mean()), 4), *interval(boot[:, j])]
            for j, m in enumerate(METRICS)
        }
    for other in ("cvss", "epss", "random"):
        diff = table["vulnrank"] - table[other]
        boot = diff[pick].mean(axis=1)
        out["difference"][f"vulnrank-{other}"] = {
            m: [round(float(diff[:, j].mean()), 4), *interval(boot[:, j])]
            for j, m in enumerate(METRICS)
        }
        j = METRICS.index("effort100")
        out["difference"][f"vulnrank-{other}"]["effort100 better/equal/worse"] = [
            int((diff[:, j] < 0).sum()),
            int((diff[:, j] == 0).sum()),
            int((diff[:, j] > 0).sum()),
        ]
    out["rows"] = {
        ranker: {m: [round(float(v), 4) for v in values[:, j]] for j, m in enumerate(METRICS)}
        for ranker, values in table.items()
        if ranker != "random"
    }
    return out


def pooled(groups: dict[str, list[Item]], label: str, draws: np.ndarray) -> dict[str, Any]:
    """All repos merged into one list. A resampled repo's findings are repeated with it."""
    names = list(groups)
    items = [i for r in names for i in groups[r]]
    relevant = {i.key for i in items if i.labels[label]}
    if not relevant:
        return {"findings": len(items), "positives": 0}
    out: dict[str, Any] = {
        "findings": len(items),
        "positives": len(relevant),
        "unique_positive_advisories": len(
            {i.finding.advisory.id for i in items if i.labels[label]}
        ),
        "random": {k: round(v, 4) for k, v in random_metrics(len(items), len(relevant)).items()},
    }
    share: dict[str, np.ndarray] = {}
    for ranker in RANKERS:
        ordered = order(items, ranker)
        out[ranker] = {
            k: round(v, 4) for k, v in list_metrics([i.key for i in ordered], relevant).items()
        }
        repo_index = np.array([names.index(i.repo) for i in ordered])
        is_relevant = np.array([i.labels[label] for i in ordered])
        values = np.full((RESAMPLES, 2), math.nan)
        for b in range(RESAMPLES):
            weight = np.bincount(draws[b, : len(names)] % len(names), minlength=len(names))
            w = weight[repo_index]
            hits = np.cumsum(w * is_relevant)
            if hits[-1] == 0:
                continue
            position = np.cumsum(w)
            for j, fraction in enumerate((1.0, 0.8)):
                at = int(np.searchsorted(hits, math.ceil(fraction * hits[-1] - 1e-9)))
                values[b, j] = position[at] / position[-1]
        share[ranker] = values
        out[ranker]["share100_ci"] = interval(values[:, 0])
        out[ranker]["share80_ci"] = interval(values[:, 1])
    for other in ("cvss", "epss"):
        diff = share["vulnrank"] - share[other]
        out[f"vulnrank-{other} share100_ci"] = interval(diff[:, 0])
        out[f"vulnrank-{other} share80_ci"] = interval(diff[:, 1])
    return out


def describe(items: list[Item], groups: dict[str, list[Item]], draws: np.ndarray) -> dict[str, Any]:
    n = len(items)
    taus: dict[str, list[float]] = {"cvss": [], "epss": []}
    for repo_items in groups.values():
        ours = [i.key for i in order(repo_items, "vulnrank")]
        for other, values in taus.items():
            tau = kendall_tau(ours, [i.key for i in order(repo_items, other)])
            if not math.isnan(tau):
                values.append(tau)
    tau_out = {}
    for other, values in taus.items():
        arr = np.array(values)
        boot = arr[draws[:, : len(arr)] % len(arr)].mean(axis=1)
        tau_out[f"vulnrank vs {other}"] = [round(float(arr.mean()), 4), *interval(boot)]
    return {
        "repos": len(groups),
        "findings": n,
        "unique_advisories": len({i.finding.advisory.id for i in items}),
        "findings_per_repo_min_median_max": [
            int(x) for x in np.percentile([len(g) for g in groups.values()], [0, 50, 100])
        ],
        "missing_epss": sum(i.finding.epss is None for i in items),
        "missing_cvss": sum(i.finding.cvss_score is None for i in items),
        "cvss_at_least_7": sum((i.finding.cvss_score or 0) >= 7 for i in items),
        "in_kev_at_as_of": sum(i.finding.kev is not None for i in items),
        "with_symbol_data": sum(bool(i.finding.advisory.symbols) for i in items),
        "reachability": dict(Counter(i.finding.reachability.status.value for i in items)),
        "reachability_with_symbols": dict(
            Counter(
                i.finding.reachability.status.value for i in items if i.finding.advisory.symbols
            )
        ),
        "dependency_kind": dict(Counter(i.finding.dependency.kind.value for i in items)),
        "positives": {lab: sum(i.labels[lab] for i in items) for lab in LABELS},
        "unique_positives": {
            lab: len({i.finding.advisory.id for i in items if i.labels[lab]}) for lab in LABELS
        },
        "kendall_tau": tau_out,
    }


def evaluate(scenario: str) -> dict[str, Any]:
    everything, as_of = load_items(scenario)
    rng = np.random.default_rng(SEED)
    draws = rng.integers(0, 2**31, size=(RESAMPLES, len(as_of)))
    result: dict[str, Any] = {
        "as_of": [min(as_of.values()), max(as_of.values())],
        "repos_scanned": len(as_of),
    }
    populations = {
        "known_at_as_of": [i for i in everything if i.known],
        "all_advisories": everything,
    }
    for name, items in populations.items():
        groups: dict[str, list[Item]] = {}
        for item in items:
            groups.setdefault(item.repo, []).append(item)
        result[name] = {"description": describe(items, groups, draws)}
        for label in LABELS:
            result[name][label] = {
                "per_repo": per_repo(groups, label, draws),
                "pooled": pooled(groups, label, draws),
            }
        print(f"\n######## {scenario} / {name}")
        print(json.dumps(result[name]["description"]))
        for label in LABELS:
            block = result[name][label]
            print(f"== {label}: repos with positives {block['per_repo']['repos_with_positives']}")
            print("  pooled", json.dumps(block["pooled"]))
            for kind in ("mean", "difference"):
                for ranker, row in block["per_repo"].get(kind, {}).items():
                    print(f"  {kind} {ranker}: {json.dumps(row)}")
    return result


def main() -> None:
    result: dict[str, Any] = {
        "bootstrap": {"resamples": RESAMPLES, "seed": SEED, "unit": "repo", "interval": "95%"}
    }
    for scenario in SCENARIOS:
        result[scenario] = evaluate(scenario)
    out = Path("eval/results.json")
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
