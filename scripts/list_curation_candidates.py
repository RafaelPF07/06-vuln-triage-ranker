"""Which advisories would gain most from symbol data? Counts only; shows no labels.

An entry in symbols.toml matters only where the package is imported. This lists the advisories
known at as_of with status "imported", by number of repos, so that curation effort follows
frequency and not the outcome of the evaluation.
Usage: uv run python scripts/list_curation_candidates.py [N]
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    count: Counter[tuple[str, str, str]] = Counter()
    for path in sorted(Path("data/processed/eval-lagged").glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        for f in data["vulnrank"]["findings"]:
            known = (f["published"] or "")[:10] <= data["repo"]["as_of"]
            if known and f["reachability"] == "imported":
                count[(f["package"], f["id"], f["summary"][:90])] += 1
    for (package, vid, summary), n in count.most_common(limit):
        print(f"{n:3} {package:18} {vid} {summary}")


if __name__ == "__main__":
    main()
