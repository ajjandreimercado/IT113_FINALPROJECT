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

OUT = Path("reports/eda/pattern_probes.json")
EXAMPLES_PER_PATTERN = 3

PATTERNS: dict[str, str] = {
    "credential_harvesting": (
        r"\b(?:verify|validate|confirm|re-?enter|re-?activate|update|renew)\b"
        r"[^.\n]{0,40}\b(?:password|account|login|sign[- ]?in|credentials?|"
        r"e-?mail address|mailbox|membership)\b"
        r"|\bpassword (?:expired|expiration|validation|reset)\b"
        r"|\b(?:disk quota|mailbox (?:storage )?(?:full|quota))\b"
    ),
    "urgency_deadline_pressure": (
        r"\b(?:urgent(?:ly)?|immediately|right away|asap|within \d+ ?(?:hours?|hrs?|days?)|"
        r"final (?:warning|notice|reminder)|last warning|action required|"
        r"will be (?:suspended|terminated|closed|deactivated|deleted)|"
        r"expire[sd]?|expiring|overdue)\b"
    ),
    "authority_impersonation": (
        r"\b(?:hr department|human resources department|help ?desk|it (?:support|department|"
        r"helpdesk|service ?desk)|system(?:s)? administrator|payroll department|"
        r"security team|account team|billing department)\b"
    ),
    "brand_impersonation": (
        r"\b(?:paypal|amazon|prime video|microsoft|office ?365|outlook|onedrive|sharepoint|"
        r"netflix|apple|icloud|dhl|fedex|ups|usps|wetransfer|dropbox|docusign|geek ?squad|"
        r"norton|mcafee|chase|wells fargo|bank of america|m& ?t bank|hmrc|\bato\b|\birs\b)\b"
    ),
    "file_share_lure": (
        r"(?:shared (?:a |an )?(?:file|document|folder|report)|item shared with you|"
        r"you(?:'ve| have)? received a[^.\n]{0,30}document|new document received|"
        r"view (?:the )?(?:document|file)|download (?:the )?(?:attachment|document|file))"
    ),
    "delivery_pretext": (
        r"\b(?:package|parcel|shipment|shipping|delivery|courier|customs|"
        r"tracking (?:number|code|id))\b"
    ),
    "invoice_payment_fraud": (
        r"\b(?:invoices?|remittances?|purchase orders?|"
        r"payment (?:receipts?|received|advices?|advce)|"
        r"wire transfers?|bank (?:details|transfers?)|swift code|"
        r"billing (?:statements?|service))"
    ),
    "callback_lure_phone_number": (
        r"(?:\bcall (?:us|now|immediately|our|this)\b|toll[- ]?free|helpline|"
        r"customer (?:care|support|service) (?:number|line))"
        r"|\+?1?[\s.-]?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b"
    ),
    "lookalike_or_opaque_link": (
        r"https?://\d{1,3}(?:\.\d{1,3}){3}"
        r"|https?://[^/\s\"'<>]*(?:secure[-.]|[-.]secure|verify|login|signin|account|"
        r"update|billing)[^/\s\"'<>]*"
        r"|https?://[^/\s\"'<>]*\.(?:xyz|top|buzz|click|icu|cfd|sbs|ru|cn|tk|monster)"
        r"(?=[:/?\#\s\"'<>]|$)"
    ),
}

# Attachment extensions that carry executable or macro-capable payloads.
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".hta", ".jar", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".ace",
    ".docm", ".xlsm", ".pptm", ".xls", ".doc", ".rtf", ".htm", ".html", ".svg",
}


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
            risky = extensions & DANGEROUS_EXTENSIONS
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


REPLY_PREFIX = re.compile(r"^\s*(?:re|fw|fwd)\s*:", re.IGNORECASE)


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
