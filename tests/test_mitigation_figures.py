"""Every figure cited in reports/MITIGATION_STRATEGY.md must match the artifacts.

Same contract as the M1 and M3 figure audits. A mitigation's priority is argued from a
prevalence number, so a stale number here is an argument for the wrong control.

Skips when the artifacts are absent (produced by scripts/explore.py, scripts/probe.py and
scripts/evaluate.py against gitignored raw data).
"""

import json
import math
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "MITIGATION_STRATEGY.md"
PROBES = ROOT / "reports" / "eda" / "pattern_probes.json"
STATS = ROOT / "reports" / "eda" / "stats.json"
EVALUATION = ROOT / "reports" / "model" / "evaluation.json"
ERRORS = ROOT / "reports" / "model" / "errors.md"


@pytest.fixture(scope="module")
def artifacts():
    paths = (REPORT, PROBES, STATS, EVALUATION, ERRORS)
    if not all(path.exists() for path in paths):
        pytest.skip("run scripts.explore, scripts.probe and scripts.evaluate first")
    prose = " ".join(REPORT.read_text(encoding="utf-8").split())
    return (
        prose,
        json.loads(PROBES.read_text(encoding="utf-8")),
        json.loads(STATS.read_text(encoding="utf-8")),
        json.loads(EVALUATION.read_text(encoding="utf-8")),
        ERRORS.read_text(encoding="utf-8"),
    )


# Patterns a mitigation is argued from: the phishing prevalence is the load-bearing number.
RECOMMENDED_FROM = (
    "credential_harvesting",
    "file_share_lure",
    "invoice_payment_fraud",
    "urgency_deadline_pressure",
    "authority_impersonation",
    "lookalike_or_opaque_link",
)
# Patterns section 7 rejects: there the LEGITIMATE prevalence is what rules the control out.
REJECTED_ON = ("brand_impersonation", "delivery_pretext", "callback_lure_phone_number")


def test_every_cited_pattern_prevalence_and_lift_matches(artifacts):
    report, probes, _, _, _ = artifacts
    for name in RECOMMENDED_FROM:
        measured = probes["text_patterns"][name]
        share = measured["phishing_hits"] / probes["phishing_rows"] * 100
        assert f"{share:.2f} %" in report, f"{name}: phishing share {share:.2f} not cited"
        assert f"{measured['lift']:.1f}" in report or f"{measured['lift']:.2f}" in report, (
            f"{name}: lift {measured['lift']} not cited"
        )
    for name in REJECTED_ON:
        measured = probes["text_patterns"][name]
        share = measured["legitimate_hits"] / probes["legitimate_rows"] * 100
        assert f"{share:.2f} %" in report, f"{name}: legitimate share {share:.2f} not cited"
        assert f"{measured['lift']:.2f}" in report, f"{name}: lift not cited"


def test_attachment_figures_match(artifacts):
    report, probes, _, _, _ = artifacts
    attachments = probes["attachments"]
    for klass in ("phishing", "legitimate"):
        count = attachments["with_attachment"][klass]
        total = attachments["messages_scanned"][klass]
        share = attachments["with_attachment_share"][klass] * 100
        assert f"{count} of {total:,}" in report, f"{klass} attachment count not cited"
        assert f"{share:.2f} %" in report
    assert f"{attachments['with_dangerous_extension']['phishing']} flagged" in report
    # Units: probe.py counts MESSAGES carrying the extension, not attachments.
    extension, extension_count = attachments["top_extensions"]["phishing"][0]
    assert f"{extension_count} carry an `{extension}` attachment" in report


def test_forged_thread_figures_match(artifacts):
    report, probes, _, _, _ = artifacts
    threads = probes["forged_reply_threads"]
    phishing, legitimate = threads["phishing"], threads["legitimate"]
    assert f"{phishing['without_thread_headers']} of the {phishing['reply_prefix']}" in report
    assert f"{legitimate['without_thread_headers']} of {legitimate['reply_prefix']}" in report


def test_inverted_url_finding_matches(artifacts):
    """The rejection of link-based rules rests on these two numbers."""
    report, _, stats, _, _ = artifacts
    phishing = stats["per_class"]["phishing"]["url_bearing_share"] * 100
    legitimate = stats["per_class"]["legitimate"]["url_bearing_share"] * 100
    assert f"{phishing:.2f} %" in report
    assert f"{legitimate:.2f} %" in report


def test_detector_performance_figures_match(artifacts):
    report, _, _, evaluation, _ = artifacts
    default = evaluation["held_out_at_default_threshold"]
    assert f"{default['recall_phishing']:.4f}" in report
    assert f"**{default['confusion']['false_negative']}**" in report
    recommended = evaluation["held_out_at_cost_optimal"]["1:1"]
    assert f"{recommended['recall_phishing']:.4f}" in report
    assert f"{recommended['threshold']:.4f}" in report
    spread = evaluation["stability_repeated_holdout"]["summary"]["recall_phishing"]
    for statistic in ("mean", "std", "min", "max"):
        assert f"{spread[statistic]:.4f}" in report, f"recall {statistic} not cited"


def test_urgency_removal_arithmetic_is_reproducible(artifacts):
    """M-09 rests on these five numbers; rebuild them from the two artifacts."""
    report, _, _, evaluation, errors = artifacts
    coefficient = evaluation["importances"]["security_features"][
        "pattern:urgency_deadline_pressure"
    ]["coefficient"]
    false_positives = errors.split("## False positives")[1]
    scores = [float(value) for value in re.findall(r"\(score ([0-9.]+)\)", false_positives)]
    assert len(scores) == evaluation["error_profile"]["false_positives"]["count"]
    for score in scores:
        logit = math.log(score / (1 - score)) - coefficient
        without_urgency = 1 / (1 + math.exp(-logit))
        assert without_urgency < 0.5, "removing urgency must drop every false positive"
        assert f"{score:.3f} → {without_urgency:.3f}" in report, (
            f"{score:.3f} → {without_urgency:.3f} not cited"
        )
