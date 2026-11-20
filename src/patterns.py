"""Attack-pattern expressions shared by measurement (M1) and features (M2).

These are the patterns measured in `reports/VULNERABILITY_ASSESSMENT.md` §3-§4, with
the lift each one scored on the 2026-11-20 corpus recorded beside it. The lift is the
security rationale a feature built on the pattern inherits — a pattern with lift near
1.0 is as common in legitimate mail and is kept only because the assessment publishes
it as rejected, not because it is expected to help.

One definition, two consumers: `scripts/probe.py` measures prevalence, `src/features.py`
turns the same expressions into model features. If they drifted apart, the model would
not be built on the indicators the report defends.
"""

from __future__ import annotations

import re

# pattern name -> (expression, measured lift, assessment section)
PATTERN_SPECS: dict[str, tuple[str, float, str]] = {
    "credential_harvesting": (
        r"\b(?:verify|validate|confirm|re-?enter|re-?activate|update|renew)\b"
        r"[^.\n]{0,40}\b(?:password|account|login|sign[- ]?in|credentials?|"
        r"e-?mail address|mailbox|membership)\b"
        r"|\bpassword (?:expired|expiration|validation|reset)\b"
        r"|\b(?:disk quota|mailbox (?:storage )?(?:full|quota))\b",
        76.63,
        "3A",
    ),
    "urgency_deadline_pressure": (
        r"\b(?:urgent(?:ly)?|immediately|right away|asap|within \d+ ?(?:hours?|hrs?|days?)|"
        r"final (?:warning|notice|reminder)|last warning|action required|"
        r"will be (?:suspended|terminated|closed|deactivated|deleted)|"
        r"expire[sd]?|expiring|overdue)\b",
        6.39,
        "3D",
    ),
    "authority_impersonation": (
        r"\b(?:hr department|human resources department|help ?desk|it (?:support|department|"
        r"helpdesk|service ?desk)|system(?:s)? administrator|payroll department|"
        r"security team|account team|billing department)\b",
        11.35,
        "3E",
    ),
    "brand_impersonation": (
        r"\b(?:paypal|amazon|prime video|microsoft|office ?365|outlook|onedrive|sharepoint|"
        r"netflix|apple|icloud|dhl|fedex|ups|usps|wetransfer|dropbox|docusign|geek ?squad|"
        r"norton|mcafee|chase|wells fargo|bank of america|m& ?t bank|hmrc|\bato\b|\birs\b)\b",
        1.83,
        "4",
    ),
    "file_share_lure": (
        r"(?:shared (?:a |an )?(?:file|document|folder|report)|item shared with you|"
        r"you(?:'ve| have)? received a[^.\n]{0,30}document|new document received|"
        r"view (?:the )?(?:document|file)|download (?:the )?(?:attachment|document|file))",
        138.36,
        "3B",
    ),
    "delivery_pretext": (
        r"\b(?:package|parcel|shipment|shipping|delivery|courier|customs|"
        r"tracking (?:number|code|id))\b",
        1.16,
        "4",
    ),
    "invoice_payment_fraud": (
        r"\b(?:invoices?|remittances?|purchase orders?|"
        r"payment (?:receipts?|received|advices?|advce)|"
        r"wire transfers?|bank (?:details|transfers?)|swift code|"
        r"billing (?:statements?|service))",
        39.73,
        "3C",
    ),
    "callback_lure_phone_number": (
        r"(?:\bcall (?:us|now|immediately|our|this)\b|toll[- ]?free|helpline|"
        r"customer (?:care|support|service) (?:number|line))"
        r"|\+?1?[\s.-]?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b",
        1.16,
        "4",
    ),
    "lookalike_or_opaque_link": (
        r"https?://\d{1,3}(?:\.\d{1,3}){3}"
        r"|https?://[^/\s\"'<>]*(?:secure[-.]|[-.]secure|verify|login|signin|account|"
        r"update|billing)[^/\s\"'<>]*"
        r"|https?://[^/\s\"'<>]*\.(?:xyz|top|buzz|click|icu|cfd|sbs|ru|cn|tk|monster)"
        r"(?=[:/?\#\s\"'<>]|$)",
        2.0,
        "3G",
    ),
}

PATTERNS: dict[str, str] = {name: spec[0] for name, spec in PATTERN_SPECS.items()}

COMPILED: dict[str, re.Pattern[str]] = {
    name: re.compile(expression, re.IGNORECASE) for name, expression in PATTERNS.items()
}

# Attachment extensions worth flagging. Named "risky", not "dangerous": the corpus
# contains no macro-capable or executable attachments at all (assessment §3F), and the
# flagged hits are HTML/SVG credential forms and archives.
RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
    ".wsf", ".hta", ".jar", ".lnk", ".iso", ".img", ".zip", ".rar", ".7z", ".ace",
    ".docm", ".xlsm", ".pptm", ".xls", ".doc", ".rtf", ".htm", ".html", ".svg",
}

# A reply prefix with no In-Reply-To/References is fabricated continuity (§3C).
REPLY_PREFIX = re.compile(r"^\s*(?:re|fw|fwd)\s*:", re.IGNORECASE)

URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
