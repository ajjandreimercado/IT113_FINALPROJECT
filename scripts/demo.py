"""Live demonstration for the defence ([[ProjectReport]], TASK-006).

    python -m scripts.demo                 score real held-out messages
    python -m scripts.demo "some text"     score a message you paste in

Shows the model deciding on messages it never saw in training: the ones it is sure
about, and — deliberately — the ones it gets wrong. The misses are the point. They are
the documented failure modes from `reports/EVALUATION.md` §6.5, and showing them is
stronger than hiding them.

Cold start is about 20 seconds, so this is safe to run live. It reads the recommended
threshold from `reports/model/evaluation.json` rather than hard-coding it, so the demo
cannot drift from the report.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402

from src import corpus  # noqa: E402
from src import model as model_module  # noqa: E402

EVALUATION = Path("reports/model/evaluation.json")
FALLBACK_THRESHOLD = 0.4039
SHOW_PER_GROUP = 3
WIDTH = 104


def recommended_threshold() -> float:
    """The 1:1 cost-optimal point the report recommends, read from its own artifact."""
    if EVALUATION.exists():
        measured = json.loads(EVALUATION.read_text(encoding="utf-8"))
        return float(measured["cost_optimal_thresholds"]["1:1"])
    return FALLBACK_THRESHOLD


def fit():
    if not any(corpus.RAW_DIR.glob("*")):
        raise SystemExit(
            "No corpus in data/raw/. Run `python -m src.corpus` first — it downloads "
            "about 17 MB, so do it before the presentation, not during it."
        )
    print("Loading the corpus ...", flush=True)
    frame = corpus.load()
    print(f"  {len(frame):,} messages. Splitting (campaign-aware) ...", flush=True)
    train, test = corpus.split(frame)
    print(f"  train {len(train):,} / held out {len(test):,}. Fitting the model ...", flush=True)
    pipeline = model_module.build()
    pipeline.fit(train, train["label"])
    print("  ready.\n", flush=True)
    return pipeline, test


def row(label: str, score: float, threshold: float, subject: str, truth: int | None) -> str:
    verdict = "BLOCK" if score >= threshold else "deliver"
    if truth is None:
        mark = ""
    else:
        mark = "ok" if (score >= threshold) == bool(truth) else "MISS"
    return f"{label:<12}{score:<9.3f}{verdict:<9}{mark:<6}{subject[:60]}"


def score_text(pipeline, text: str, threshold: float) -> None:
    """Score pasted text, and say which indicators drove the score.

    The explanation is not decoration. Short, modern, benign messages score high against
    this corpus — the benign class is 2003 mailing-list traffic, so brevity alone pushes a
    message up, and an innocent phrase like "the shared folder" fires the highest-lift
    pattern in the project. A bare number would look like a bug; naming the indicators
    shows it is the corpus limitation the report documents, and it is what mitigation
    M-10 asks a real deployment to surface.
    """
    from src.patterns import COMPILED

    # A pasted message has no HTML, so the anchor-mismatch feature is 0 by construction.
    frame = pd.DataFrame([{"text": text, "link_text_mismatch": 0}])
    score = float(pipeline.predict_proba(frame)[0, 1])
    words = len(text.split())
    fired = [name for name, regex in COMPILED.items() if regex.search(text)]

    print(f"{'SCORE':<12}{'VERDICT':<10}WORDS")
    print("-" * 44)
    print(f"{score:<12.3f}{('BLOCK' if score >= threshold else 'deliver'):<10}{words}")
    print(f"\nIndicators fired: {', '.join(fired) if fired else 'none'}")
    print(f"Threshold {threshold:.4f}. Pasted text has no HTML, so the link-mismatch feature reads 0.")

    if words < 60:
        print(
            "\nNote: at under 60 words this is in the range where the model is least"
            "\nreliable. Message brevity is its single strongest feature, and the benign"
            "\nhalf of the corpus is long 2003 mailing-list threads, so a short modern"
            "\nmessage can score high even when nothing about it is phishing. That is"
            "\nlimitation 1 in the report, not a defect in the code."
        )


def main() -> None:
    threshold = recommended_threshold()
    pipeline, test = fit()

    if len(sys.argv) > 1:
        score_text(pipeline, " ".join(sys.argv[1:]), threshold)
        return

    scored = test.assign(score=pipeline.predict_proba(test)[:, 1])
    phishing = scored[scored.label == 1]
    legitimate = scored[scored.label == 0]

    print(f"Scoring {len(scored)} held-out messages at threshold {threshold:.4f}.\n")
    print(f"{'TRUTH':<12}{'SCORE':<9}{'VERDICT':<9}{'':<6}SUBJECT")
    print("-" * WIDTH)

    caught = phishing.nlargest(SHOW_PER_GROUP, "score")
    missed = phishing.nsmallest(2, "score")
    quiet = legitimate.nsmallest(SHOW_PER_GROUP, "score")
    for _, item in caught.iterrows():
        print(row("phishing", item.score, threshold, item.subject, 1))
    print()
    for _, item in missed.iterrows():
        print(row("phishing", item.score, threshold, item.subject, 1))
    print()
    for _, item in quiet.iterrows():
        print(row("legitimate", item.score, threshold, item.subject, 0))

    flagged = scored.score >= threshold
    delivered = int(((scored.label == 1) & ~flagged).sum())
    blocked = int(((scored.label == 0) & flagged).sum())
    print("-" * WIDTH)
    print(
        f"Across all {len(scored)} held-out messages: {int(((scored.label == 1) & flagged).sum())} "
        f"phishing caught, {delivered} delivered, {blocked} legitimate withheld."
    )
    print(
        "The two misses above are documented failure modes: one is padded to 400 words, "
        "\nthe other is plausible prose that fires no attack pattern at all."
    )

    # Self-check: the demo's whole claim is that it shows both a catch and a miss.
    assert caught.score.max() >= threshold, "no caught phishing to show"
    assert missed.score.min() < threshold, "no missed phishing to show"
    assert quiet.score.max() < threshold, "a 'quiet' legitimate message would be blocked"


if __name__ == "__main__":
    main()
