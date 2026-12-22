"""Ranking metrics for the evaluation. CORE -- Rafael writes this. Claude: explain, review, test.

The evaluation question: "If a team fixes findings in the order a tool suggests, how fast do
they fix the ones that matter?" You need (a) a ground-truth label of "matters" that the tool
did not use as an input, and (b) metrics that reward putting those findings near the top.

Ground truth is the hard part -- see CLAUDE.md "Evaluation methodology". Candidate labels:
  * later-KEV: CVE added to KEV *after* the repo's as_of date (tool only sees KEV up to as_of)
  * later-EPSS: EPSS >= 0.1 at any time in the 12 months after as_of
  * reachable-confirmed: Rafael manually confirms reachability for a sample of findings
Never use a label that is also a model input at the same date, or the result is circular.

Metrics to implement (all take ranked advisory keys, best first):
  precision_at_k   fraction of the top k that are relevant
  recall_at_k      fraction of all relevant items that appear in the top k
  ndcg_at_k        discounted cumulative gain with graded relevance, normalised to [0, 1]
                   DCG@k = sum_{i=1..k} (2^rel_i - 1) / log2(i + 1);  nDCG = DCG / ideal DCG
  effort_to_cover  how many fixes (from the top) until `fraction` of relevant items are fixed
  kendall_tau      rank agreement between two orderings of the same items, in [-1, 1]
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def precision_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> float:
    raise NotImplementedError("Rafael: |top-k ∩ relevant| / k; decide what k > len(ranked) means.")


def recall_at_k(ranked: Sequence[str], relevant: set[str], k: int) -> float:
    raise NotImplementedError(
        "Rafael: |top-k ∩ relevant| / |relevant|; define the empty-relevant case."
    )


def ndcg_at_k(ranked: Sequence[str], gains: Mapping[str, float], k: int) -> float:
    raise NotImplementedError(
        "Rafael: see the formula in the module docstring; return 0.0 if ideal DCG is 0."
    )


def effort_to_cover(ranked: Sequence[str], relevant: set[str], fraction: float = 1.0) -> int:
    raise NotImplementedError(
        "Rafael: smallest n such that the top n contain >= ceil(fraction * |relevant|) relevant items."
    )


def kendall_tau(order_a: Sequence[str], order_b: Sequence[str]) -> float:
    raise NotImplementedError(
        "Rafael: tau-a over items present in both orders: (concordant - discordant) / (n choose 2). "
        "Check it on a 4-item example you work out by hand first."
    )
