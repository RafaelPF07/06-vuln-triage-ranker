"""CORE evaluation metrics. xfail until Rafael implements evaluation/metrics.py."""

import math

import pytest

from vulnrank.evaluation.metrics import (
    effort_to_cover,
    kendall_tau,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
)

pytestmark = [pytest.mark.core, pytest.mark.xfail(reason="core: not implemented yet", strict=False)]

RANKED = ["a", "b", "c", "d", "e"]
RELEVANT = {"b", "e"}


def test_precision_recall() -> None:
    assert precision_at_k(RANKED, RELEVANT, 2) == 0.5
    assert recall_at_k(RANKED, RELEVANT, 2) == 0.5
    assert recall_at_k(RANKED, RELEVANT, 5) == 1.0


def test_ndcg_perfect_and_worse() -> None:
    gains = {"b": 1.0, "e": 1.0}
    assert ndcg_at_k(["b", "e", "a"], gains, 3) == pytest.approx(1.0)
    expected = (1 / math.log2(3) + 1 / math.log2(6)) / (1 + 1 / math.log2(3))
    assert ndcg_at_k(RANKED, gains, 5) == pytest.approx(expected)
    assert ndcg_at_k(RANKED, {}, 5) == 0.0


def test_effort_to_cover() -> None:
    assert effort_to_cover(RANKED, RELEVANT, 1.0) == 5
    assert effort_to_cover(RANKED, RELEVANT, 0.5) == 2


def test_kendall_tau() -> None:
    assert kendall_tau(["a", "b", "c"], ["a", "b", "c"]) == 1.0
    assert kendall_tau(["a", "b", "c"], ["c", "b", "a"]) == -1.0
    assert kendall_tau(["a", "b", "c", "d"], ["b", "a", "c", "d"]) == pytest.approx(4 / 6)
