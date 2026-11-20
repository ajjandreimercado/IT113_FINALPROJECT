"""Contracts for the evaluation helpers ([[Evaluation]] invariants)."""

import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import evaluation  # noqa: E402


def test_confusion_counts():
    actual = np.array([0, 0, 1, 1, 1])
    predicted = np.array([0, 1, 1, 1, 0])
    assert evaluation.confusion(actual, predicted) == {
        "true_negative": 1,
        "false_positive": 1,
        "false_negative": 1,
        "true_positive": 2,
    }


def test_metrics_at_threshold_moves_recall_and_precision():
    actual = np.array([0, 0, 1, 1])
    scores = np.array([0.2, 0.6, 0.55, 0.95])

    strict = evaluation.metrics_at(actual, scores, 0.9)
    assert strict["recall_phishing"] == pytest.approx(0.5)
    assert strict["precision_phishing"] == pytest.approx(1.0)

    lenient = evaluation.metrics_at(actual, scores, 0.5)
    assert lenient["recall_phishing"] == pytest.approx(1.0)
    # Metrics are rounded to 4 decimals for the JSON artifact.
    assert lenient["precision_phishing"] == pytest.approx(2 / 3, abs=1e-4)


def test_metrics_at_zero_threshold_flags_everything():
    actual = np.array([0, 1])
    scores = np.array([0.01, 0.99])
    wide_open = evaluation.metrics_at(actual, scores, 0.0)
    assert wide_open["confusion"]["false_positive"] == 1
    assert wide_open["confusion"]["false_negative"] == 0


# A false negative is a delivered phish; a false positive is blocked legitimate mail.
# The threshold that minimises total cost therefore depends on how much worse the
# delivered phish is, which is a security judgement, not a statistical one.
def test_cost_optimal_threshold_tightens_when_errors_cost_the_same():
    actual = np.array([0, 1, 0, 1])
    scores = np.array([0.1, 0.3, 0.5, 0.9])
    # Equal costs: catching the 0.3 phish costs one false positive, so both options
    # cost 1. The tie is broken toward the quieter model, i.e. the 0.9 message only —
    # reported as the midpoint between 0.5 and 0.9 (see the next test for why).
    assert evaluation.cost_optimal_threshold(actual, scores, false_negative_cost=1) == pytest.approx(0.7)


def test_cost_optimal_threshold_loosens_when_misses_cost_more():
    actual = np.array([0, 1, 0, 1])
    scores = np.array([0.1, 0.3, 0.5, 0.9])
    # A delivered phish now costs 10 blocked messages, so accepting one false
    # positive to catch the second phish is worth it: the 0.3 message must be caught,
    # which the midpoint between 0.1 and 0.3 achieves.
    assert evaluation.cost_optimal_threshold(actual, scores, false_negative_cost=10) == pytest.approx(0.2)


def test_returned_threshold_is_not_a_score_so_rounding_cannot_change_it():
    """Review caught this: the optimum sat exactly on a held-out message's score.

    Reported to two decimals it crossed that message, so the published metrics
    belonged to a different operating point than the published threshold. Returning
    the midpoint between adjacent achievable scores leaves room to round.
    """
    actual = np.array([0, 0, 1, 1])
    scores = np.array([0.10, 0.40, 0.4151, 0.95])
    threshold = evaluation.cost_optimal_threshold(actual, scores, false_negative_cost=5)
    assert threshold not in set(scores.tolist())
    strict = evaluation.metrics_at(actual, scores, threshold)
    rounded = evaluation.metrics_at(actual, scores, round(threshold, 2))
    assert strict["confusion"] == rounded["confusion"]


def test_cost_optimal_threshold_rejects_a_nonsensical_cost():
    with pytest.raises(ValueError):
        evaluation.cost_optimal_threshold(np.array([0, 1]), np.array([0.2, 0.8]), false_negative_cost=0)
