"""Exploratory analysis of the phishing corpus (M1, rubric A evidence).

Rebuilds the corpus from data/raw/ so the figures, the stats file and
data/processed/corpus.csv can never disagree, then writes:

    reports/eda/stats.json             every number cited in the assessment
    reports/eda/class_balance.png
    reports/eda/length_distribution.png
    reports/eda/samples.md             5 messages per class, fixed seed

Run: python -m scripts.explore
"""

from __future__ import annotations

import json
import re
import sys
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus  # noqa: E402

OUT_DIR = Path("reports/eda")
SEED = 42
URL_PATTERN = re.compile(r"https?://|www\.", re.IGNORECASE)
CLASS_NAMES = {0: "legitimate", 1: "phishing"}


def length_stats(series) -> dict:
    chars = series.str.len()
    words = series.str.split().str.len()
    out = {}
    for name, values in (("chars", chars), ("words", words)):
        out[name] = {
            "min": int(values.min()),
            "q25": float(values.quantile(0.25)),
            "median": float(values.median()),
            "q75": float(values.quantile(0.75)),
            "max": int(values.max()),
        }
    return out


def plot_class_balance(counts, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5, 4))
    labels = [CLASS_NAMES[k] for k in counts]
    ax.bar(labels, list(counts.values()), color=["#4c72b0", "#c44e52"])
    for index, value in enumerate(counts.values()):
        ax.text(index, value, f"{value:,}", ha="center", va="bottom")
    ax.set_ylabel("messages")
    ax.set_title("Class balance")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def plot_length_distribution(frame, path: Path) -> None:
    words = frame["text"].str.split().str.len()
    cutoff = words.quantile(0.99)
    fig, ax = plt.subplots(figsize=(6.5, 4))
    for label, color in ((0, "#4c72b0"), (1, "#c44e52")):
        subset = words[frame["label"] == label].clip(upper=cutoff)
        ax.hist(subset, bins=50, alpha=0.6, label=CLASS_NAMES[label], color=color, density=True)
    ax.set_xlabel(f"words per message (clipped at 99th percentile = {cutoff:.0f})")
    ax.set_ylabel("density")
    ax.set_title("Message length by class")
    ax.legend()
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path, dpi=150, bbox_inches="tight")
    plt.close(fig)


def write_samples(frame, path: Path) -> None:
    lines = [
        "# Inspected samples",
        "",
        f"Five messages per class, `random_state={SEED}`, bodies truncated to 400 characters.",
        "Cite these by `source_file` + `message_id`.",
        "",
    ]
    for label in (1, 0):
        lines.append(f"## {CLASS_NAMES[label]} (label {label})")
        lines.append("")
        subset = frame[frame["label"] == label].sample(5, random_state=SEED)
        for _, row in subset.iterrows():
            excerpt = " ".join(row["text"].split())[:400]
            lines += [
                f"- **`{row['source_file']}` / `{row['message_id']}`**",
                f"  - subject: `{row['subject'] or '(none)'}`",
                f"  - excerpt: {excerpt}",
                "",
            ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    frame, drops = corpus.load_report(out=corpus.PROCESSED_CSV)

    counts = {int(k): int(v) for k, v in frame["label"].value_counts().sort_index().items()}
    rows = len(frame)
    assert sum(counts.values()) == rows, "class counts must sum to the row count"
    assert set(counts) == {0, 1}, "both classes must be present"

    per_class = {}
    for label in (0, 1):
        subset = frame[frame["label"] == label]
        per_class[CLASS_NAMES[label]] = {
            "rows": int(len(subset)),
            "share": round(len(subset) / rows, 4),
            "length": length_stats(subset["text"]),
            "subject_missing": int((subset["subject"] == "").sum()),
            "url_bearing": int(subset["text"].str.contains(URL_PATTERN).sum()),
            "url_bearing_share": round(
                float(subset["text"].str.contains(URL_PATTERN).mean()), 4
            ),
        }

    stats = {
        "generated_on": date.today().isoformat(),
        "corpus_csv": str(corpus.PROCESSED_CSV).replace("\\", "/"),
        "rows": rows,
        "messages_parsed": rows + sum(drops.values()),
        "dropped_by_reason": drops,
        "rows_by_source": {
            source: int(n) for source, n in frame["source_file"].value_counts().sort_index().items()
        },
        "per_class": per_class,
        "defects_found": [
            f"{drops['duplicate_text']} duplicate message bodies removed "
            "(repeated phishing campaigns and resent list mail)",
            f"{drops['pseudo_message']} non-email pseudo-message removed "
            "(Pine/IMAP folder bookkeeping entry)",
            f"{sum(v['subject_missing'] for v in per_class.values())} messages carry no Subject line",
            "class imbalance: the positive class is the minority, so accuracy alone is misleading",
            "benign and phishing classes come from different collectors and different years "
            "(2003 vs 2024); headers are discarded to limit the shortcut, style drift remains",
        ],
    }

    (OUT_DIR / "stats.json").write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")
    plot_class_balance(counts, OUT_DIR / "class_balance.png")
    plot_length_distribution(frame, OUT_DIR / "length_distribution.png")
    write_samples(frame, OUT_DIR / "samples.md")

    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
