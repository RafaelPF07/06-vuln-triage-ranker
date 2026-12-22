"""Summarise eval/reachability_review.csv with 95% Wilson intervals.

Labels: Claude, from reading the code at the pinned commits. Awaiting Rafael's check.
Repos are not named; row n is line n printed by scripts/sample_unreachable.py
when the sample was drawn; later fixes changed one of the 30 draws (ADR-011).
  claim_holds            the literal verdict: the project's own code does not import the package
                         (not_imported) or does not use the vulnerable symbol (no_path)
  vulnerable_code_runs   the practical question: does it run anyway, through a framework, a
                         server or another dependency? yes / no / unclear
Usage: uv run python scripts/review_precision.py
"""

from __future__ import annotations

import csv
import math
from pathlib import Path


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p = k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (centre - half) / (1 + z * z / n), (centre + half) / (1 + z * z / n)


def main() -> None:
    with Path("eval/reachability_review.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    for kind in ("not_imported", "no_path"):
        part = [r for r in rows if r["kind"] == kind]
        n = len(part)
        holds = sum(r["claim_holds"] == "yes" for r in part)
        safe = sum(r["vulnerable_code_runs"] == "no" for r in part)
        runs = sum(r["vulnerable_code_runs"] == "yes" for r in part)
        lo, hi = wilson(holds, n)
        print(f"{kind}: literal claim holds {holds}/{n} ({lo:.0%} to {hi:.0%})")
        lo, hi = wilson(safe, n)
        print(f"  confirmed unreachable in practice {safe}/{n} ({lo:.0%} to {hi:.0%})")
        print(f"  runs through another component {runs}/{n}, unclear {n - safe - runs}/{n}")


if __name__ == "__main__":
    main()
