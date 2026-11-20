"""Measure the prevalence of each attack pattern claimed in the assessment.

Every pattern in reports/VULNERABILITY_ASSESSMENT.md must cite a number from
this script, not an impression. A pattern that is as common in legitimate mail
as in phishing is reported as a weak indicator, not hidden.

Attachment evidence cannot come from corpus.csv (the loader drops attachment
parts), so it is measured directly from the raw mail.

Run: python -m scripts.probe
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus  # noqa: E402
from src.patterns import (  # noqa: E402
    PATTERNS,
    REPLY_PREFIX,
    RISKY_ATTACHMENT_EXTENSIONS,
)

OUT = Path("reports/eda/pattern_probes.json")
EXAMPLES_PER_PATTERN = 3


def probe_text(frame: pd.DataFrame) -> dict:
    results = {}
    phishing = frame[frame["label"] == 1]
    legitimate = frame[frame["label"] == 0]
    for name, pattern in PATTERNS.items():
        regex = re.compile(pattern, re.IGNORECASE)
        hits_phish = phishing["text"].str.contains(regex)
        hits_legit = legitimate["text"].str.contains(regex)
        results[name] = {
            "phishing_hits": int(hits_phish.sum()),
            "phishing_share": round(float(hits_phish.mean()), 4),
            "legitimate_hits": int(hits_legit.sum()),
            "legitimate_share": round(float(hits_legit.mean()), 4),
            "lift": round(float(hits_phish.mean() / hits_legit.mean()), 2)
            if hits_legit.mean() > 0
            else None,
            "examples": [
                {
                    "source_file": row["source_file"],
                    "message_id": row["message_id"],
                    "subject": row["subject"],
                }
                for _, row in phishing[hits_phish].head(EXAMPLES_PER_PATTERN).iterrows()
            ],
        }
        assert results[name]["phishing_hits"] <= len(phishing)
        assert results[name]["legitimate_hits"] <= len(legitimate)
    return results


def probe_attachments(raw_dir: Path = corpus.RAW_DIR) -> dict:
    """Attachment filenames, read from raw mail because the loader drops those parts."""
    per_class = {0: Counter(), 1: Counter()}
    carriers = {0: 0, 1: 0}
    dangerous = {0: 0, 1: 0}
    totals = {0: 0, 1: 0}
    examples = []
    for source_file, label in sorted(corpus.MANIFEST.items()):
        for message in corpus._messages(raw_dir / source_file):
            if corpus.PSEUDO_SUBJECT in corpus._subject(message):
                continue  # same denominator as every other probe
            totals[label] += 1
            names = [
                part.get_filename()
                for part in message.walk()
                if part.get_filename()
            ]
            if not names:
                continue
            carriers[label] += 1
            extensions = {Path(n).suffix.lower() for n in names}
            per_class[label].update(extensions)
            risky = extensions & RISKY_ATTACHMENT_EXTENSIONS
            if risky:
                dangerous[label] += 1
                if label == 1 and len(examples) < 6:
                    message_id = message.get("Message-ID", "").strip().strip("<>")
                    examples.append(
                        {
                            "source_file": source_file,
                            "message_id": message_id,
                            "subject": corpus._subject(message)[:90],
                            "filenames": names[:3],
                        }
                    )
    return {
        "messages_scanned": {"legitimate": totals[0], "phishing": totals[1]},
        "with_attachment": {"legitimate": carriers[0], "phishing": carriers[1]},
        "with_attachment_share": {
            "legitimate": round(carriers[0] / totals[0], 4) if totals[0] else None,
            "phishing": round(carriers[1] / totals[1], 4) if totals[1] else None,
        },
        "with_dangerous_extension": {"legitimate": dangerous[0], "phishing": dangerous[1]},
        "top_extensions": {
            "legitimate": per_class[0].most_common(10),
            "phishing": per_class[1].most_common(10),
        },
        "examples": examples,
    }


def probe_forged_threads(raw_dir: Path = corpus.RAW_DIR) -> dict:
    """A reply prefix with no thread headers is fabricated continuity.

    Needs raw mail: In-Reply-To and References are discarded by the loader.
    """
    counts = {0: {"total": 0, "reply_prefix": 0, "without_thread_headers": 0},
              1: {"total": 0, "reply_prefix": 0, "without_thread_headers": 0}}
    for source_file, label in sorted(corpus.MANIFEST.items()):
        for message in corpus._messages(raw_dir / source_file):
            subject = corpus._subject(message)
            if corpus.PSEUDO_SUBJECT in subject:
                continue
            counts[label]["total"] += 1
            if not REPLY_PREFIX.match(subject):
                continue
            counts[label]["reply_prefix"] += 1
            if not (message.get("In-Reply-To") or message.get("References")):
                counts[label]["without_thread_headers"] += 1
    return {"legitimate": counts[0], "phishing": counts[1]}


def main() -> None:
    frame = pd.read_csv(corpus.PROCESSED_CSV, keep_default_na=False)
    assert set(frame["label"]) == {0, 1}, "run `python -m scripts.explore` first"
    report = {
        "corpus_rows": len(frame),
        "phishing_rows": int((frame["label"] == 1).sum()),
        "legitimate_rows": int((frame["label"] == 0).sum()),
        "text_patterns": probe_text(frame),
        "attachments": probe_attachments(),
        "forged_reply_threads": probe_forged_threads(),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
