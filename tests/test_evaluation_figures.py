"""Every figure cited in reports/EVALUATION.md must match the measured artifacts.

Same contract as tests/test_report_figures.py, applied to M3: the report is a graded
deliverable whose numbers are hand-written into prose, so they are rebuilt here from
reports/model/evaluation.json and the report must contain them.

Skips when the artifact is absent (produced by `python -m scripts.evaluate` against
gitignored raw data).
"""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "EVALUATION.md"
ARTIFACT = ROOT / "reports" / "model" / "evaluation.json"


@pytest.fixture(scope="module")
def artifacts():
    if not (REPORT.exists() and ARTIFACT.exists()):
        pytest.skip("run `python -m scripts.evaluate` first")
    return REPORT.read_text(encoding="utf-8"), json.loads(ARTIFACT.read_text(encoding="utf-8"))


def test_split_shape_is_cited(artifacts):
    report, measured = artifacts
    assert f"**{measured['rows']['test']} messages, {measured['positives']['test']} phishing" in report
    share = measured["positives"]["test"] / measured["rows"]["test"] * 100
    assert f"({share:.1f} %)" in report


def test_accuracy_only_baseline_is_cited(artifacts):
    report, measured = artifacts
    assert f"{measured['baseline_always_legitimate']['accuracy'] * 100:.2f} % accuracy" in report


def test_default_threshold_metrics_and_confusion_are_cited(artifacts):
    report, measured = artifacts
    default = measured["held_out_at_default_threshold"]
    for key in ("accuracy", "precision_phishing", "recall_phishing", "f1_phishing"):
        assert f"{default[key]:.4f}" in report, f"{key} not cited"
    counts = default["confusion"]
    assert f"{counts['true_positive']} caught" in report
    assert f"**{counts['false_negative']} delivered**" in report
    assert f"**{counts['false_positive']} blocked**" in report
    assert f"{counts['true_negative']} correctly delivered" in report


def test_cost_optimal_thresholds_are_cited(artifacts):
    report, measured = artifacts
    for ratio, point in measured["held_out_at_cost_optimal"].items():
        assert f"| {ratio} |" in report, f"cost ratio {ratio} missing from the table"
        assert f"{point['threshold']:.2f}" in report
        assert f"{point['precision_phishing']:.4f}" in report
        assert f"{point['recall_phishing']:.4f}" in report


def test_stability_summary_is_cited(artifacts):
    report, measured = artifacts
    summary = measured["stability_repeated_holdout"]["summary"]
    for metric, spread in summary.items():
        for statistic in ("mean", "std", "min", "max"):
            assert f"{spread[statistic]:.4f}" in report, f"{metric}.{statistic} not cited"
    for seed in measured["stability_repeated_holdout"]["seeds"]:
        assert str(seed) in report


def test_rank_correlation_is_cited(artifacts):
    report, measured = artifacts
    correlation = measured["importances"]["coefficient_vs_measured_lift"]
    assert f"{correlation['spearman_rho']:.3f}" in report
    assert f"p = {correlation['p_value']:.4f}" in report
    assert f"n = {correlation['n_patterns']}" in report


def test_every_security_coefficient_is_cited(artifacts):
    report, measured = artifacts
    for name, detail in measured["importances"]["security_features"].items():
        assert f"`{name}`" in report, f"{name} not named in the report"
        assert f"{abs(detail['coefficient']):.3f}" in report, f"{name} coefficient not cited"


def test_error_profile_counts_are_cited(artifacts):
    report, measured = artifacts
    negatives = measured["error_profile"]["false_negatives"]
    positives = measured["error_profile"]["false_positives"]
    assert f"{negatives['count']} phishing messages delivered" in report
    assert f"{positives['count']} legitimate messages withheld" in report
    assert f"Median length {negatives['median_words']} words" in report
    assert f"Median length {positives['median_words']} words" in report
    assert f"**{negatives['no_pattern_fired']} of the {negatives['count']} fired no attack pattern" in report
    assert f"{negatives['carries_a_url']} carried a URL" in report


def test_cited_message_ids_exist_in_the_error_listing(artifacts):
    """A grader must be able to find every quoted error case."""
    report, _ = artifacts
    errors = (ROOT / "reports" / "model" / "errors.md").read_text(encoding="utf-8")
    import re

    listed = set(re.findall(r"\*\*`([^`]+)`\*\*", errors))
    quoted = set(re.findall(r"`([^`\s/]+@[^`\s/]+)`", report))
    missing = []
    for cited in quoted:
        if cited in listed:
            continue
        # Long ids are abbreviated in prose with an ellipsis: match head and tail.
        head, _, tail = cited.partition("…")
        if tail and any(known.startswith(head) and known.endswith(tail) for known in listed):
            continue
        missing.append(cited)
    assert not missing, f"cited error ids absent from errors.md: {missing}"
