"""The submitted report must agree with the artifacts, and the renderer must escape.

Same contract as the M1, M3 and M4 figure audits, applied to the document that is actually
graded: `[[ProjectReport]]`'s invariant is that every claim traces to a committed run.
"""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

REPORT = ROOT / "reports" / "FINAL_REPORT.md"
STATS = ROOT / "reports" / "eda" / "stats.json"
PROBES = ROOT / "reports" / "eda" / "pattern_probes.json"
METRICS = ROOT / "reports" / "model" / "metrics.json"
EVALUATION = ROOT / "reports" / "model" / "evaluation.json"


@pytest.fixture(scope="module")
def artifacts():
    paths = (REPORT, STATS, PROBES, METRICS, EVALUATION)
    if not all(path.exists() for path in paths):
        pytest.skip("run scripts.explore, scripts.probe, scripts.train and scripts.evaluate first")
    prose = " ".join(REPORT.read_text(encoding="utf-8").split())
    return (prose,) + tuple(json.loads(path.read_text(encoding="utf-8")) for path in paths[1:])


def test_corpus_figures_match(artifacts):
    report, stats, *_ = artifacts
    assert f"**{stats['rows']:,} delivered email messages**" in report
    assert f"{stats['per_class']['phishing']['rows']} confirmed" in report
    assert f"{stats['per_class']['legitimate']['rows']:,} legitimate messages" in report
    assert f"{stats['messages_parsed']:,}" in report
    for name in ("phishing", "legitimate"):
        klass = stats["per_class"][name]
        assert f"{klass['share'] * 100:.2f} %" in report
        assert f"{klass['url_bearing_share'] * 100:.2f} %" in report
        assert f"{klass['length']['words']['median']:.1f}" in report
        assert f"{klass['length']['chars']['median']:,.1f}" in report


def test_every_pattern_figure_matches(artifacts):
    report, _, probes, *_ = artifacts
    for name, measured in probes["text_patterns"].items():
        phishing = measured["phishing_hits"] / probes["phishing_rows"] * 100
        legitimate = measured["legitimate_hits"] / probes["legitimate_rows"] * 100
        assert f"{phishing:.2f} %" in report, f"{name}: phishing share not cited"
        assert f"{legitimate:.2f} %" in report, f"{name}: legitimate share not cited"
        assert (
            f"{measured['lift']:.1f}" in report or f"{measured['lift']:.2f}" in report
        ), f"{name}: lift not cited"


def test_attachment_and_thread_figures_match(artifacts):
    report, _, probes, *_ = artifacts
    attachments = probes["attachments"]
    for klass in ("phishing", "legitimate"):
        count = attachments["with_attachment"][klass]
        share = attachments["with_attachment_share"][klass] * 100
        assert f"{count} ({share:.2f} %)" in report
        assert f"n={attachments['messages_scanned'][klass]:,}" in report
    threads = probes["forged_reply_threads"]["phishing"]
    assert f"{threads['without_thread_headers']} of those {threads['reply_prefix']}" in report


def test_campaign_group_counts_match(artifacts):
    """Review found these quoted from a run predating a change to normalize().

    They had no artifact to check against, so nothing caught the drift. Now they do.
    """
    report, _, _, metrics, _ = artifacts
    groups = metrics["campaign_groups"]
    assert f"**{groups['groups']:,} groups over {groups['rows']:,} rows**" in report
    assert f"({groups['singletons']:,} singletons, largest group {groups['largest']})" in report


def test_model_comparison_matches(artifacts):
    report, _, _, metrics, _ = artifacts
    for name, result in metrics["results"].items():
        held_out = result["test"]
        for key in ("accuracy", "precision_phishing", "recall_phishing", "f1_phishing"):
            assert f"{held_out[key]:.4f}" in report, f"{name}: {key} not cited"


def test_evaluation_figures_match(artifacts):
    report, _, _, _, evaluation = artifacts
    default = evaluation["held_out_at_default_threshold"]
    counts = default["confusion"]
    assert f"{counts['true_positive']} caught" in report
    assert f"**{counts['false_negative']} delivered**" in report
    assert f"**{counts['false_positive']} blocked**" in report
    assert f"{counts['true_negative']} correctly delivered" in report
    recommended = evaluation["held_out_at_cost_optimal"]["1:1"]
    assert f"{recommended['threshold']:.4f}" in report
    assert f"{recommended['recall_phishing']:.4f}" in report
    for metric, spread in evaluation["stability_repeated_holdout"]["summary"].items():
        for statistic in ("mean", "std", "min", "max"):
            assert f"{spread[statistic]:.4f}" in report, f"stability {metric}.{statistic} missing"
    correlation = evaluation["importances"]["coefficient_vs_measured_lift"]
    assert f"{correlation['spearman_rho']:.3f}" in report
    assert f"{correlation['p_value_exact_permutation']:.4f}" in report


def test_submission_filename_convention_is_intact(artifacts):
    """The literal `group_name` token is required, not a placeholder left unfilled."""
    report, *_ = artifacts
    assert "group_name_IT113_Mercado_Gonzaga.pdf" in report
    built = ROOT / "submission" / "group_name_IT113_Mercado_Gonzaga.pdf"
    if built.exists():
        assert built.stat().st_size > 150_000


# --- renderer ---------------------------------------------------------------


def test_inline_escapes_angle_brackets_before_adding_markup():
    """The report quotes a URL containing <recipient>; unescaped it would break the PDF."""
    from scripts.build_report import inline

    assert inline("?login=<recipient>") == "?login=&lt;recipient&gt;"
    assert inline("a & b") == "a &amp; b"


def test_inline_converts_the_markup_the_report_uses():
    from scripts.build_report import inline

    assert inline("**bold**") == "<b>bold</b>"
    assert inline("*italic*") == "<i>italic</i>"
    assert "Courier" in inline("`code`")
    # An asterisk inside a word is not emphasis, and must not open a tag.
    assert "<i>" not in inline("file*name and 2*3")


def test_inline_leaves_plain_text_alone():
    from scripts.build_report import inline

    assert inline("ordinary sentence") == "ordinary sentence"


# --- defence demo -----------------------------------------------------------


def test_demo_verdict_labelling_is_right():
    """This label is read aloud on a projector; a wrong one misreports the model."""
    from scripts.demo import row

    assert "BLOCK" in row("phishing", 0.90, 0.4039, "s", 1) and "ok" in row("phishing", 0.90, 0.4039, "s", 1)
    assert "MISS" in row("phishing", 0.10, 0.4039, "s", 1)
    assert "ok" in row("legitimate", 0.10, 0.4039, "s", 0)
    assert "MISS" in row("legitimate", 0.90, 0.4039, "s", 0)
    # A pasted message has no ground truth, so no correctness mark may be claimed.
    marked = row("pasted", 0.90, 0.4039, "s", None)
    assert "ok" not in marked and "MISS" not in marked


def test_demo_reads_the_threshold_from_the_report_artifact():
    """Hard-coding it would let the demo drift from the recommendation it demonstrates."""
    import json

    from scripts.demo import recommended_threshold

    artifact = ROOT / "reports" / "model" / "evaluation.json"
    if not artifact.exists():
        pytest.skip("run `python -m scripts.evaluate` first")
    measured = json.loads(artifact.read_text(encoding="utf-8"))
    assert recommended_threshold() == measured["cost_optimal_thresholds"]["1:1"]
