"""How much does the order move when each weight changes by +/-50%? (ADR-004)

Compares the changed order with the default one: mean Kendall tau, mean overlap of the top 10,
and how many repos get a different first item. Uses the lagged scenario, findings known at as_of; does not use
the labels, so it cannot be used to tune anything.
Writes eval/sensitivity.json. Usage: uv run python scripts/sensitivity.py
"""

from __future__ import annotations

import json
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

from eval_data import load_items

from vulnrank.evaluation.metrics import kendall_tau
from vulnrank.models import Finding
from vulnrank.scoring import DEFAULT_WEIGHTS, Weights, rank


def order(findings: list[Finding], weights: Weights) -> list[str]:
    return [
        f"{s.finding.dependency.key}=={s.finding.dependency.version}|{s.finding.advisory.id}"
        for s in rank(findings, weights)
    ]


def main() -> None:
    items, _ = load_items()
    repos: dict[str, list[Finding]] = {}
    for item in items:
        if item.known:
            repos.setdefault(item.repo, []).append(item.finding)
    base = {r: order(fs, DEFAULT_WEIGHTS) for r, fs in repos.items()}
    rows: list[dict[str, Any]] = []
    for f in fields(Weights):
        value = getattr(DEFAULT_WEIGHTS, f.name)
        if isinstance(value, bool):
            continue
        for factor in (0.5, 1.5):
            changed = replace(DEFAULT_WEIGHTS, **{f.name: value * factor})
            taus, overlaps, first = [], [], 0
            for repo, findings in repos.items():
                new = order(findings, changed)
                if len(new) < 2:
                    continue
                taus.append(kendall_tau(base[repo], new))
                k = min(10, len(new))
                overlaps.append(len(set(base[repo][:k]) & set(new[:k])) / k)
                first += new[0] != base[repo][0]
            rows.append(
                {
                    "weight": f.name,
                    "from": value,
                    "to": round(value * factor, 6),
                    "mean_tau": round(sum(taus) / len(taus), 4),
                    "min_tau": round(min(taus), 4),
                    "top10_overlap": round(sum(overlaps) / len(overlaps), 4),
                    "repos_with_new_first": first,
                    "repos": len(taus),
                }
            )
    Path("eval/sensitivity.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    print(f"{'weight':30} {'from':>6} {'to':>6} {'tau':>6} {'min':>6} {'top10':>6} new first")
    for r in rows:
        print(
            f"{r['weight']:30} {r['from']:6g} {r['to']:6g} {r['mean_tau']:6.3f} "
            f"{r['min_tau']:6.3f} {r['top10_overlap']:6.3f} {r['repos_with_new_first']}/{r['repos']}"
        )


if __name__ == "__main__":
    main()
