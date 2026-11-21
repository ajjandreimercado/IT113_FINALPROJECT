"""Train the phishing classifier end to end ([[ThreatClassifier]]).

Single command, clean checkout:  python -m scripts.train

Rebuilds the corpus from data/raw/, makes the one fixed-seed stratified split, fits the
chosen model and the reported baseline on the training rows only, and writes held-out
metrics to reports/model/metrics.json.

Full evaluation — confusion matrix, cross-validation, error analysis and the mapping of
coefficients back onto attack patterns — belongs to M3 ([[Evaluation]]), not here. The
metrics below exist to prove the pipeline trains and to record the baseline comparison
that [[ThreatClassifier]] requires.
"""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)

from src import corpus  # noqa: E402
from src import model as model_module  # noqa: E402
from src.features import FEATURE_NAMES, rationales  # noqa: E402

OUT = Path("reports/model/metrics.json")
MODELS = ("logistic_regression", "naive_bayes", "security_features_only")


def score(fitted, frame) -> dict:
    predicted = fitted.predict(frame)
    actual = frame["label"]
    return {
        "accuracy": round(float(accuracy_score(actual, predicted)), 4),
        "precision_phishing": round(float(precision_score(actual, predicted, zero_division=0)), 4),
        "recall_phishing": round(float(recall_score(actual, predicted, zero_division=0)), 4),
        "f1_phishing": round(float(f1_score(actual, predicted, zero_division=0)), 4),
    }


def campaign_group_counts(frame) -> dict:
    """How the campaign-aware split groups the corpus ([[30_DECISIONS]] DEC-008)."""
    from collections import Counter

    sizes = Counter(Counter(corpus.campaign_groups(frame)).values())
    return {
        "threshold": corpus.DUPLICATE_THRESHOLD,
        "rows": int(len(frame)),
        "groups": int(sum(sizes.values())),
        "singletons": int(sizes[1]),
        "largest": int(max(sizes)),
    }


def main() -> None:
    # Downloads only what is missing, so the documented single command really does
    # work on a clean checkout (data/raw/ is gitignored).
    corpus.fetch()
    frame = corpus.load(out=corpus.PROCESSED_CSV)
    train, test = corpus.split(frame)

    # [[FeatureEngineering]] invariant: no row may appear on both sides, or the metrics
    # below are measuring memorisation.
    assert set(train["message_id"]).isdisjoint(test["message_id"])

    results = {}
    for name in MODELS:
        pipeline = model_module.build(name)
        pipeline.fit(train, train["label"])  # fit sees training rows only
        results[name] = {"train": score(pipeline, train), "test": score(pipeline, test)}
        transformers = pipeline.named_steps["features"].named_transformers_
        lexical = len(transformers["tfidf"].vocabulary_) if "tfidf" in transformers else 0
        results[name]["n_features"] = {
            "lexical": lexical,
            "security": len(FEATURE_NAMES),
        }

    report = {
        "generated_on": date.today().isoformat(),
        "chosen_model": MODELS[0],
        "algorithm_baseline": MODELS[1],
        "leakage_free_floor": MODELS[2],
        "seed": corpus.SEED,
        "test_size": corpus.TEST_SIZE,
        "rows": {"train": len(train), "test": len(test)},
        "positives": {"train": int(train["label"].sum()), "test": int(test["label"].sum())},
        # Emitted so the written reports cite a measured number: review found the group
        # counts had been quoted from a run predating a change to normalize(), with no
        # artifact to check them against.
        "campaign_groups": campaign_group_counts(frame),
        "security_features": rationales(),
        "results": results,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"train {len(train)} rows ({train['label'].sum()} phishing) | "
          f"test {len(test)} rows ({test['label'].sum()} phishing)")
    for name, scores in results.items():
        held_out = scores["test"]
        print(
            f"{name:20} test  acc {held_out['accuracy']:.4f}  "
            f"precision {held_out['precision_phishing']:.4f}  "
            f"recall {held_out['recall_phishing']:.4f}  f1 {held_out['f1_phishing']:.4f}"
        )
    print(f"\nwrote {OUT}")


if __name__ == "__main__":
    main()
