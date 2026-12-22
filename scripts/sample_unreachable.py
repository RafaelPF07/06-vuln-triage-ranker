"""Sample 30 "not reachable" verdicts for manual review (CLAUDE.md, evaluation step 7).

"Not reachable" means NOT_IMPORTED, or IMPORTED with known symbols and no path. Several
advisories of one package share a NOT_IMPORTED verdict, so the sampling unit is
(repo, package) for NOT_IMPORTED and (repo, advisory) for the other. Half the sample comes from
each kind, because they fail in different ways. Lagged scenario, findings known at as_of.
Writes data/processed/review_sample.json. Usage: uv run python scripts/sample_unreachable.py
"""

from __future__ import annotations

import json
import random
from collections import Counter
from pathlib import Path

from eval_data import load_items

from vulnrank.models import Reachability

SEED = 7
PER_KIND = 15


def main() -> None:
    items, _ = load_items("lagged")
    kinds: dict[str, dict[str, dict[str, object]]] = {"not_imported": {}, "no_path": {}}
    for item in items:
        f = item.finding
        if not item.known:
            continue
        if f.reachability.status is Reachability.NOT_IMPORTED:
            kind, unit = "not_imported", f"{item.repo}|{f.dependency.name}"
        elif f.reachability.status is Reachability.IMPORTED and f.advisory.symbols:
            kind, unit = "no_path", f"{item.repo}|{f.advisory.id}"
        else:
            continue
        kinds[kind].setdefault(
            unit,
            {
                "kind": kind,
                "repo": item.repo,
                "package": f.dependency.name,
                "dependency": f.dependency.kind.value,
                "advisory": f.advisory.id,
                "summary": f.advisory.summary,
                "symbols": [s.qualname for s in f.advisory.symbols],
                "sites": f.reachability.sites,
                "caveats": f.reachability.caveats,
            },
        )
    rng = random.Random(SEED)
    sample = [
        units[key]
        for units in kinds.values()
        for key in sorted(rng.sample(sorted(units), min(PER_KIND, len(units))))
    ]
    print("population", {k: len(v) for k, v in kinds.items()})
    print("sample", dict(Counter(str(s["kind"]) for s in sample)))
    out = Path("data/processed/review_sample.json")
    out.write_text(json.dumps(sample, indent=1), encoding="utf-8")
    for i, s in enumerate(sample, start=1):
        print(i, s["kind"], s["repo"], s["package"], s["dependency"], s["advisory"], s["sites"])


if __name__ == "__main__":
    main()
