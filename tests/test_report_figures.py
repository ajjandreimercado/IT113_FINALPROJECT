"""Every figure cited in the assessment must still match the measured artifacts.

The report is the graded deliverable, so a stale number in it is a defect. These
assertions build the expected strings from reports/eda/*.json and check that the
report contains them — if a re-run moves a number, this fails instead of the
report quietly lying.

Skips when the artifacts are absent (they are produced by scripts/explore.py and
scripts/probe.py against gitignored raw data).
"""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "VULNERABILITY_ASSESSMENT.md"
STATS = ROOT / "reports" / "eda" / "stats.json"
PROBES = ROOT / "reports" / "eda" / "pattern_probes.json"


@pytest.fixture(scope="module")
def artifacts():
    if not (REPORT.exists() and STATS.exists() and PROBES.exists()):
        pytest.skip("run `python -m scripts.explore` and `python -m scripts.probe` first")
    return (
        REPORT.read_text(encoding="utf-8"),
        json.loads(STATS.read_text(encoding="utf-8")),
        json.loads(PROBES.read_text(encoding="utf-8")),
    )


def test_corpus_totals_are_cited_correctly(artifacts):
    report, stats, _ = artifacts
    assert f"{stats['rows']:,} delivered email messages" in report
    assert f"{stats['per_class']['phishing']['rows']} confirmed phishing" in report
    assert f"{stats['per_class']['legitimate']['rows']:,} legitimate messages" in report
    assert f"{stats['messages_parsed']:,} messages parsed" in report


def test_class_shares_and_lengths_are_cited_correctly(artifacts):
    report, stats, _ = artifacts
    for name in ("phishing", "legitimate"):
        klass = stats["per_class"][name]
        assert f"{klass['share'] * 100:.2f} %" in report
        assert f"{klass['length']['words']['median']:.1f}" in report
        assert f"{klass['length']['chars']['median']:,.1f}" in report
        assert f"{klass['url_bearing_share'] * 100:.2f} %" in report


def test_every_pattern_hit_count_and_lift_is_cited(artifacts):
    report, stats, probes = artifacts
    phishing_rows = probes["phishing_rows"]
    legitimate_rows = probes["legitimate_rows"]
    for name, measured in probes["text_patterns"].items():
        phish_share = measured["phishing_hits"] / phishing_rows * 100
        legit_share = measured["legitimate_hits"] / legitimate_rows * 100
        assert f"{measured['phishing_hits']} messages ({phish_share:.2f} %)" in report or (
            f"{phish_share:.2f} %" in report
        ), f"{name}: phishing prevalence not cited"
        assert f"{legit_share:.2f} %" in report, f"{name}: legitimate prevalence not cited"
        assert f"{measured['lift']:.2f}" in report or f"{measured['lift']:.1f}" in report, (
            f"{name}: lift not cited"
        )


def test_attachment_figures_are_cited(artifacts):
    report, _, probes = artifacts
    attachments = probes["attachments"]
    assert f"{attachments['messages_scanned']['phishing']} phishing" in report
    assert f"{attachments['messages_scanned']['legitimate']:,} legitimate messages" in report
    for name in ("phishing", "legitimate"):
        share = attachments["with_attachment_share"][name] * 100
        assert f"{attachments['with_attachment'][name]} ({share:.2f} %)" in report
    top_extension, top_count = attachments["top_extensions"]["phishing"][0]
    assert f"`{top_extension}` ({top_count})" in report


def test_forged_thread_figures_are_cited(artifacts):
    report, _, probes = artifacts
    threads = probes["forged_reply_threads"]
    phishing, legitimate = threads["phishing"], threads["legitimate"]
    assert f"{phishing['reply_prefix']} of {phishing['total']} phishing messages" in report
    share = phishing["without_thread_headers"] / phishing["reply_prefix"] * 100
    assert f"{phishing['without_thread_headers']} of those {phishing['reply_prefix']}" in report
    assert f"{share:.1f} %" in report
    legit_share = legitimate["without_thread_headers"] / legitimate["reply_prefix"] * 100
    assert f"{legitimate['without_thread_headers']} ({legit_share:.1f} %)" in report


def test_every_quoted_message_id_exists_in_the_corpus(artifacts):
    """A citation a grader cannot verify is worse than no citation.

    Review found one cited id with a wrong TLD (`@cyclesmith.biz` for `.bike`);
    this closes that class of typo.
    """
    report, _, _ = artifacts
    csv = ROOT / "data" / "processed" / "corpus.csv"
    if not csv.exists():
        pytest.skip("run `python -m scripts.explore` first")
    import pandas as pd

    known = set(pd.read_csv(csv, keep_default_na=False)["message_id"])
    # Message ids contain no slashes; the exclusion keeps quoted URLs out.
    quoted = set(re.findall(r"`([^`\s/]+@[^`\s/]+|phishing-2024#\d+)`", report))
    # Ids shortened with an ellipsis in prose are checked by prefix.
    unknown = []
    for cited in quoted:
        if cited in known:
            continue
        stem = cited.rstrip(".")
        if stem.endswith("..") or cited.endswith("..."):
            prefix = cited.rstrip(".")
            if any(k.startswith(prefix) for k in known):
                continue
        unknown.append(cited)
    assert not unknown, f"cited message ids not present in the corpus: {unknown}"


def test_drop_accounting_is_cited(artifacts):
    report, stats, _ = artifacts
    drops = stats["dropped_by_reason"]
    assert f"**{drops['duplicate_text']} duplicate message bodies**" in report
    assert f"**{drops['pseudo_message']} non-email pseudo-message**" in report
