"""Evaluate the classifier and translate the numbers into security findings (M3).

Single command:  python -m scripts.evaluate

Writes:
    reports/model/evaluation.json      every figure the write-up cites
    reports/model/confusion_matrix.png
    reports/model/threshold_curve.png
    reports/model/errors.md            the inspected false negatives and positives

Stability is measured by **repeated campaign-aware hold-out** rather than k-fold: the
split in `src/corpus.py` is the only one that holds both required properties at once
(stratified, and whole campaigns on one side), and sklearn's grouped splitters do not
stratify — `StratifiedGroupKFold` was measured producing a 72.5 %-positive fold on this
data. Five seeds of the same splitter give the spread without giving up either property.
"""

from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus, evaluation  # noqa: E402
from src import model as model_module  # noqa: E402
from src.features import FEATURE_NAMES, rationales  # noqa: E402
from src.patterns import PATTERN_SPECS  # noqa: E402

OUT_DIR = Path("reports/model")
STABILITY_SEEDS = (42, 7, 13, 2024, 99)
# How many blocked legitimate messages one delivered phish is worth. Reported across a
# range because it is the organisation's judgement, not a measurable property.
COST_RATIOS = (1, 5, 10, 25)
ERRORS_SHOWN = 6
TOP_LEXICAL = 15


def fit_default():
    frame = corpus.load()
    train, test = corpus.split(frame)
    pipeline = model_module.build()
    pipeline.fit(train, train["label"])
    scores = pipeline.predict_proba(test)[:, 1]
    return pipeline, train, test, scores


def stability(seeds) -> dict:
    """Repeated campaign-aware hold-out: mean and spread per metric."""
    frame = corpus.load()
    runs = []
    for seed in seeds:
        train, test = corpus.split(frame, seed=seed)
        pipeline = model_module.build()
        pipeline.fit(train, train["label"])
        scores = pipeline.predict_proba(test)[:, 1]
        run = evaluation.metrics_at(test["label"], scores, 0.5)
        run["seed"] = seed
        run["test_rows"] = len(test)
        runs.append(run)
    keys = ("accuracy", "precision_phishing", "recall_phishing", "f1_phishing")
    return {
        "seeds": list(seeds),
        "per_seed": runs,
        "summary": {key: evaluation.summarize([run[key] for run in runs]) for key in keys},
    }


def plot_confusion(counts: dict, path: Path) -> None:
    grid = np.array(
        [
            [counts["true_negative"], counts["false_positive"]],
            [counts["false_negative"], counts["true_positive"]],
        ]
    )
    fig, ax = plt.subplots(figsize=(5.2, 4.4))
    ax.imshow(grid, cmap="Blues")
    labels = [
        ["correctly delivered", "legitimate mail blocked"],
        ["phish delivered", "phish caught"],
    ]
    for row in range(2):
        for column in range(2):
            ax.text(
                column,
                row,
                f"{grid[row, column]:,}\n{labels[row][column]}",
                ha="center",
                va="center",
                color="white" if grid[row, column] > grid.max() / 2 else "black",
                fontsize=9,
            )
    ax.set_xticks([0, 1], ["predicted legitimate", "predicted phishing"])
    ax.set_yticks([0, 1], ["actually legitimate", "actually phishing"])
    ax.set_title("Held-out confusion matrix (threshold 0.5)")
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_threshold_curve(actual, scores, chosen: dict, path: Path) -> None:
    grid = np.linspace(0.01, 0.99, 99)
    precision, recall = [], []
    for threshold in grid:
        point = evaluation.metrics_at(actual, scores, threshold)
        precision.append(point["precision_phishing"])
        recall.append(point["recall_phishing"])
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    ax.plot(grid, precision, label="precision (phishing)", color="#4c72b0")
    ax.plot(grid, recall, label="recall (phishing)", color="#c44e52")
    for ratio, threshold in chosen.items():
        ax.axvline(threshold, linestyle="--", linewidth=1, color="#777")
        ax.text(threshold, 0.02, f" {ratio}:1", fontsize=8, color="#555")
    ax.set_xlabel("decision threshold (dashed: cost-optimal for FN:FP ratios)")
    ax.set_ylabel("score")
    ax.set_title("Precision and recall against the decision threshold")
    ax.legend(loc="lower left")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def pattern_firings(row) -> list[str]:
    import re

    fired = []
    for name, (expression, _, _) in PATTERN_SPECS.items():
        if re.search(expression, row["text"], re.IGNORECASE):
            fired.append(name)
    return fired


def write_errors(test, scores, threshold: float, path: Path) -> dict:
    predicted = scores >= threshold
    actual = test["label"].to_numpy().astype(bool)
    false_negatives = test[actual & ~predicted].assign(score=scores[actual & ~predicted])
    false_positives = test[~actual & predicted].assign(score=scores[~actual & predicted])

    lines = [
        "# Inspected errors",
        "",
        f"Held-out split, threshold {threshold}. "
        f"{len(false_negatives)} false negatives, {len(false_positives)} false positives.",
        "",
        "## False negatives — phishing delivered to the inbox",
        "",
    ]
    for _, row in false_negatives.sort_values("score").head(ERRORS_SHOWN).iterrows():
        lines += [
            f"- **`{row['message_id']}`** (score {row['score']:.3f})",
            f"  - subject: `{row['subject'] or '(none)'}`",
            f"  - patterns fired: {', '.join(pattern_firings(row)) or 'none'}",
            f"  - words: {len(row['text'].split())}",
            f"  - excerpt: {' '.join(row['text'].split())[:220]}",
            "",
        ]
    lines += ["## False positives — legitimate mail withheld", ""]
    for _, row in false_positives.sort_values("score", ascending=False).head(ERRORS_SHOWN).iterrows():
        lines += [
            f"- **`{row['message_id']}`** (score {row['score']:.3f})",
            f"  - subject: `{row['subject'] or '(none)'}`",
            f"  - patterns fired: {', '.join(pattern_firings(row)) or 'none'}",
            f"  - words: {len(row['text'].split())}",
            f"  - excerpt: {' '.join(row['text'].split())[:220]}",
            "",
        ]
    path.write_text("\n".join(lines), encoding="utf-8")

    def profile(frame):
        if frame.empty:
            return {}
        return {
            "count": int(len(frame)),
            "median_words": int(frame["text"].str.split().str.len().median()),
            "no_pattern_fired": int(sum(1 for _, r in frame.iterrows() if not pattern_firings(r))),
            "carries_a_url": int(frame["text"].str.contains(r"https?://|www\.", case=False).sum()),
        }

    return {"false_negatives": profile(false_negatives), "false_positives": profile(false_positives)}


def importances(pipeline) -> dict:
    tfidf = pipeline.named_steps["features"].named_transformers_["tfidf"]
    names = list(tfidf.get_feature_names_out()) + FEATURE_NAMES
    coefficients = pipeline.named_steps["classifier"].coef_[0]
    order = np.argsort(coefficients)
    written = rationales()

    security = {}
    for name in FEATURE_NAMES:
        index = names.index(name)
        pattern = name.removeprefix("pattern:")
        security[name] = {
            "coefficient": round(float(coefficients[index]), 4),
            "measured_lift": PATTERN_SPECS[pattern][1] if pattern in PATTERN_SPECS else None,
            "assessment_section": PATTERN_SPECS[pattern][2] if pattern in PATTERN_SPECS else None,
            "rationale": written[name],
        }
    # Does the model weight the attack patterns in the order M1 measured their
    # prevalence? A positive rank correlation is evidence that the learned weights are
    # tracking the assessment's findings rather than something incidental.
    from scipy.stats import spearmanr

    pattern_names = [f"pattern:{name}" for name in PATTERN_SPECS]
    lifts = [PATTERN_SPECS[name][1] for name in PATTERN_SPECS]
    weights = [security[name]["coefficient"] for name in pattern_names]
    correlation, p_value = spearmanr(lifts, weights)

    return {
        "coefficient_vs_measured_lift": {
            "spearman_rho": round(float(correlation), 4),
            "p_value": round(float(p_value), 4),
            "n_patterns": len(pattern_names),
        },
        "security_features": security,
        "top_lexical_toward_phishing": [
            {"term": names[i], "coefficient": round(float(coefficients[i]), 4)}
            for i in order[::-1][:TOP_LEXICAL]
            if names[i] not in FEATURE_NAMES
        ],
        "top_lexical_toward_legitimate": [
            {"term": names[i], "coefficient": round(float(coefficients[i]), 4)}
            for i in order[:TOP_LEXICAL]
            if names[i] not in FEATURE_NAMES
        ],
        "vocabulary_size": len(tfidf.vocabulary_),
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    corpus.fetch()
    pipeline, train, test, scores = fit_default()
    actual = test["label"]

    default = evaluation.metrics_at(actual, scores, 0.5)
    # [[Evaluation]] invariant: never report metrics on training data as the result.
    assert len(set(train["message_id"]) & set(test["message_id"])) == 0

    thresholds = {
        ratio: evaluation.cost_optimal_threshold(actual, scores, false_negative_cost=ratio)
        for ratio in COST_RATIOS
    }
    at_cost = {
        f"{ratio}:1": evaluation.metrics_at(actual, scores, threshold)
        for ratio, threshold in thresholds.items()
    }

    always_legitimate = evaluation.metrics_at(actual, np.zeros(len(actual)), 0.5)

    report = {
        "generated_on": date.today().isoformat(),
        "rows": {"train": len(train), "test": len(test)},
        "positives": {"train": int(train["label"].sum()), "test": int(actual.sum())},
        "baseline_always_legitimate": always_legitimate,
        "held_out_at_default_threshold": default,
        "cost_optimal_thresholds": {f"{r}:1": t for r, t in thresholds.items()},
        "held_out_at_cost_optimal": at_cost,
        "stability_repeated_holdout": stability(STABILITY_SEEDS),
        "error_profile": write_errors(test, scores, 0.5, OUT_DIR / "errors.md"),
        "importances": importances(pipeline),
    }
    (OUT_DIR / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    plot_confusion(default["confusion"], OUT_DIR / "confusion_matrix.png")
    plot_threshold_curve(actual, scores, thresholds, OUT_DIR / "threshold_curve.png")

    counts = default["confusion"]
    print(f"test {len(test)} rows ({int(actual.sum())} phishing)")
    print(
        f"threshold 0.50  acc {default['accuracy']}  precision {default['precision_phishing']}"
        f"  recall {default['recall_phishing']}  f1 {default['f1_phishing']}"
    )
    print(
        f"  caught {counts['true_positive']} phish, delivered {counts['false_negative']}, "
        f"blocked {counts['false_positive']} legitimate messages"
    )
    for ratio, threshold in thresholds.items():
        point = at_cost[f"{ratio}:1"]
        print(
            f"cost {ratio:>2}:1 -> threshold {threshold:.2f}  recall {point['recall_phishing']}"
            f"  precision {point['precision_phishing']}"
            f"  (delivered {point['confusion']['false_negative']},"
            f" blocked {point['confusion']['false_positive']})"
        )
    spread = report["stability_repeated_holdout"]["summary"]
    print(
        f"stability over {len(STABILITY_SEEDS)} splits: f1 {spread['f1_phishing']['mean']}"
        f" +/- {spread['f1_phishing']['std']}"
        f" (min {spread['f1_phishing']['min']}, max {spread['f1_phishing']['max']})"
    )
    print(f"\nwrote {OUT_DIR}/evaluation.json, errors.md and two figures")


if __name__ == "__main__":
    main()
