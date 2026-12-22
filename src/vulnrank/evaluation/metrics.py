"""Ranking metrics for the evaluation. CORE (written by Claude at Rafael's request, ADR-007).

The question: "If a team fixes findings in the order a tool suggests, how fast do they fix the
ones that matter?" What "matters" means (the ground truth) is defined in docs/DECISIONS.md
ADR-006. These functions only need the ranked keys, best first, and the relevant ones.

  precision_at_k   share of the top k that is relevant
  recall_at_k      share of all relevant items found in the top k
  ndcg_at_k        discounted cumulative gain, normalised to [0, 1]
                   DCG@k = sum_{i=1..k} (2^rel_i - 1) / log2(i + 1);  nDCG = DCG / ideal DCG
  effort_to_cover  fixes needed, from the top, to cover a fraction of the relevant items
  kendall_tau      agreement between two orderings of the same items, in [-1, 1]
  expected_*       the exact expected value under a random order (no simulation needed)
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from itertools import combinations


def precision_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> float:
    """|top-k and relevant| / k. A list shorter than k still divides by k, so that a short list
    cannot get a higher score just by being short."""
    if k < 1:
        raise ValueError("k must be >= 1")
    return len(set(ranked[:k]) & relevant) / k


def recall_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> float:
    """|top-k and relevant| / |relevant|. NaN if nothing is relevant: the question has no answer
    there, and a 0 or 1 would silently distort an average."""
    if not relevant:
        return math.nan
    return len(set(ranked[:k]) & relevant) / len(relevant)


def _dcg(gains: Sequence[float]) -> float:
    return sum((2**g - 1) / math.log2(i + 1) for i, g in enumerate(gains, start=1))


def ndcg_at_k(ranked: Sequence[str], gains: Mapping[str, float], k: int) -> float:
    """DCG of this order divided by the DCG of the best possible order; 0.0 if no gains."""
    ideal = _dcg(sorted(gains.values(), reverse=True)[:k])
    if ideal == 0:
        return 0.0
    return _dcg([gains.get(item, 0.0) for item in ranked[:k]]) / ideal


def _needed(relevant: int, fraction: float) -> int:
    if not 0 < fraction <= 1:
        raise ValueError("fraction must be in (0, 1]")
    return math.ceil(fraction * relevant - 1e-9)  # 1e-9: 0.8 * 5 must be 4, not 5


def effort_to_cover(ranked: Sequence[str], relevant: set[str], fraction: float = 1.0) -> int:
    """Smallest n such that the top n contain ceil(fraction * |relevant|) relevant items."""
    needed = _needed(len(relevant), fraction)
    if needed == 0:
        return 0
    found = 0
    for position, item in enumerate(ranked, start=1):
        found += item in relevant
        if found == needed:
            return position
    raise ValueError("ranking does not contain enough of the relevant items")


def kendall_tau(order_a: Sequence[str], order_b: Sequence[str]) -> float:
    """Tau-a over the items in both orders: (concordant - discordant) / (n choose 2)."""
    position = {item: i for i, item in enumerate(order_b)}
    common = [position[item] for item in order_a if item in position]
    if len(common) < 2:
        return math.nan
    agree = sum(1 if first < second else -1 for first, second in combinations(common, 2))
    return agree / math.comb(len(common), 2)


def expected_effort_random(n: int, relevant: int, fraction: float = 1.0) -> float:
    """Expected effort_to_cover for a random order of n items.

    The j-th of r relevant items sits on average at position j * (n + 1) / (r + 1): the r items
    cut the other n - r into r + 1 gaps of equal expected size.
    """
    return _needed(relevant, fraction) * (n + 1) / (relevant + 1)


def expected_ndcg_random(n: int, relevant: int, k: int) -> float:
    """Expected nDCG@k of a random order with binary gains: every position is relevant with
    probability relevant / n."""
    if not relevant:
        return 0.0
    return relevant / n * _dcg([1.0] * min(k, n)) / _dcg([1.0] * min(k, relevant))
