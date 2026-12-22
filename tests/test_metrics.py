"""CORE evaluation metrics."""

import math
from itertools import permutations

import pytest

from vulnrank.evaluation.metrics import (
    effort_to_cover,
    expected_effort_random,
    expected_ndcg_random,
    kendall_tau,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
)

pytestmark = pytest.mark.core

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


def test_edge_cases() -> None:
    assert precision_at_k(["b"], {"b"}, 5) == 0.2  # short lists still divide by k
    assert math.isnan(recall_at_k(RANKED, set(), 5))
    assert effort_to_cover(RANKED, set()) == 0
    assert math.isnan(kendall_tau(["a"], ["a"]))
    assert kendall_tau(["a", "x", "b"], ["b", "a", "y"]) == -1.0  # only common items count
    with pytest.raises(ValueError):
        precision_at_k(RANKED, RELEVANT, 0)
    with pytest.raises(ValueError):
        effort_to_cover(RANKED, {"b", "missing"})
    with pytest.raises(ValueError):
        effort_to_cover(RANKED, RELEVANT, 0)


def test_effort_fraction_is_not_pushed_up_by_float_error() -> None:
    items = [str(i) for i in range(10)]
    assert effort_to_cover(items, set(items[:5]), 0.8) == 4


def test_random_expectations_match_brute_force() -> None:
    orders = list(permutations(RANKED))
    for fraction in (0.5, 1.0):
        mean = sum(effort_to_cover(o, RELEVANT, fraction) for o in orders) / len(orders)
        assert expected_effort_random(5, 2, fraction) == pytest.approx(mean)
    gains = dict.fromkeys(RELEVANT, 1.0)
    mean = sum(ndcg_at_k(o, gains, 3) for o in orders) / len(orders)
    assert expected_ndcg_random(5, 2, 3) == pytest.approx(mean)
    assert expected_ndcg_random(5, 0, 3) == 0.0
