"""Metric helpers for [[Evaluation]].

Accuracy is never the headline: the positive class is 19 % of the corpus, so always
predicting "legitimate" scores 81 %. The reported metrics are precision, recall and F1
on the phishing class plus the confusion matrix, and the decision threshold is chosen
from the asymmetric cost of the two error types rather than left at 0.5 —

- a **false negative** is a phishing message delivered to a person's inbox,
- a **false positive** is legitimate mail withheld from them.

How much worse the first is than the second is a security judgement the organisation
makes, so `cost_optimal_threshold` takes it as a parameter instead of assuming one.
"""

from __future__ import annotations

import numpy as np


def confusion(actual, predicted) -> dict[str, int]:
    actual = np.asarray(actual).astype(int)
    predicted = np.asarray(predicted).astype(int)
    return {
        "true_negative": int(np.sum((actual == 0) & (predicted == 0))),
        "false_positive": int(np.sum((actual == 0) & (predicted == 1))),
        "false_negative": int(np.sum((actual == 1) & (predicted == 0))),
        "true_positive": int(np.sum((actual == 1) & (predicted == 1))),
    }


def metrics_at(actual, scores, threshold: float) -> dict:
    """Metrics for the phishing class when anything scoring >= threshold is flagged."""
    counts = confusion(actual, np.asarray(scores) >= threshold)
    true_positive = counts["true_positive"]
    flagged = true_positive + counts["false_positive"]
    phishing = true_positive + counts["false_negative"]
    precision = true_positive / flagged if flagged else 0.0
    recall = true_positive / phishing if phishing else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    total = sum(counts.values())
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round((true_positive + counts["true_negative"]) / total, 4) if total else 0.0,
        "precision_phishing": round(precision, 4),
        "recall_phishing": round(recall, 4),
        "f1_phishing": round(f1, 4),
        "confusion": counts,
    }


def cost_optimal_threshold(actual, scores, false_negative_cost: float) -> float:
    """The threshold minimising `false_negative_cost * FN + FP`.

    Ties are broken toward the **higher** threshold, i.e. the quieter model: if two
    thresholds cost the same, prefer the one that withholds less legitimate mail, since
    an operator who stops trusting the filter is a cost the arithmetic does not capture.

    The value returned is the **midpoint between adjacent achievable scores**, never an
    observed score. Sweeping `scores >= threshold` makes every optimum land exactly on
    some message's score, and a threshold published to two decimals then crosses that
    message: the first version of this function returned 0.415120, the score of a held-out
    phishing message, so a recommended "0.42" silently delivered it and the metrics printed
    beside the recommendation belonged to a different operating point. The midpoint yields
    the same confusion matrix with room to round.
    """
    if false_negative_cost <= 0:
        raise ValueError("false_negative_cost must be positive; a free miss has no threshold")
    actual = np.asarray(actual).astype(int)
    scores = np.asarray(scores, dtype=float)
    candidates = sorted(set(scores.tolist()) | {0.0, 1.0})

    best_index, best_cost = len(candidates) - 1, None
    for index, threshold in enumerate(candidates):
        counts = confusion(actual, scores >= threshold)
        cost = false_negative_cost * counts["false_negative"] + counts["false_positive"]
        # `<=` with ascending thresholds is what breaks ties toward the quieter model.
        if best_cost is None or cost <= best_cost:
            best_index, best_cost = index, cost

    chosen = candidates[best_index]
    if best_index == 0:
        return float(chosen)
    return float((chosen + candidates[best_index - 1]) / 2)


def summarize(values: list[float]) -> dict[str, float]:
    """Mean and spread of one metric across repeated splits."""
    array = np.asarray(values, dtype=float)
    return {
        "mean": round(float(array.mean()), 4),
        "std": round(float(array.std(ddof=1)) if array.size > 1 else 0.0, 4),
        "min": round(float(array.min()), 4),
        "max": round(float(array.max()), 4),
    }
