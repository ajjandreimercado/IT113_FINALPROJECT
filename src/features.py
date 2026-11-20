"""Security-motivated features ([[FeatureEngineering]]).

Every feature here carries a written **security** rationale and the measurement that
earned it a place, because `[[FeatureEngineering]]` requires that a feature nobody can
name cannot become a finding. Nine of the twelve are the attack patterns measured in
`reports/VULNERABILITY_ASSESSMENT.md` §3-§4, reused from `src/patterns.py` so the model
is built on the same indicators the report defends.

Two candidate features were **measured and rejected** rather than included: URL count
(median 2 in both classes; 3-or-more links in 38.2 % of phishing against 33.6 % of
legitimate) and distinct link hosts (median 1 against 2). Neither separates the classes
in this corpus, and `reports/VULNERABILITY_ASSESSMENT.md` §4 already explains why bare
link-presence measures nothing here.

Features are stateless: nothing is learned from the data, so no fit happens and this
transformer cannot leak test information into training.
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

from src.patterns import COMPILED, PATTERN_SPECS

# A link that carries the recipient's own address in its query string lets the landing
# page pre-fill a personalised fake login form (assessment §3G, the kecikekurisi.com
# example). Measured: 26.49 % of phishing against 5.55 % of legitimate, lift 4.77.
RECIPIENT_IN_URL = re.compile(
    r"https?://[^\s\"'<>]*[?&=][^\s\"'<>]*@[^\s\"'<>]+", re.IGNORECASE
)

# name -> (security rationale, measured lift or None)
EXTRA_SPECS: dict[str, tuple[str, float | None]] = {
    "link:text_host_mismatch": (
        "Anchor text shows one host while the href points at another - the deceptive-link "
        "pattern. Computed in src/corpus.py while text and target are still paired. "
        "Measured WEAK in this corpus (lift 0.88, slightly inverted): legitimate 2003 "
        "newsletters route brand-named anchors through their own click-trackers, which is "
        "structurally the same thing. Kept because it is a named deliverable and may still "
        "contribute in combination, not because it discriminates alone.",
        0.88,
    ),
    "link:recipient_in_url": (
        "The victim's own address is embedded in a link's query string, so the phishing "
        "page can personalise its fake login form.",
        4.77,
    ),
    "len:log_words": (
        "A phishing message carries no thread history, signature block or quoted reply "
        "because it only has to move the reader to one action. Median 84 words against "
        "188 for legitimate mail.",
        None,
    ),
}

FEATURE_NAMES: list[str] = [f"pattern:{name}" for name in PATTERN_SPECS] + list(EXTRA_SPECS)

# Required columns, in the order ColumnTransformer should hand them over.
INPUT_COLUMNS = ["text", "link_text_mismatch"]

MISMATCH_CAP = 5


# Bounded character classes on purpose: an unbounded [^\s]+ before the @ backtracks
# quadratically on the corpus's long base64 lines (one message is 195 KB).
EMAIL_ADDRESS = re.compile(
    r"[a-z0-9._%+!-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,4}\.[a-z]{2,24}",
    re.IGNORECASE,
)
ANY_URL = re.compile(r"(?:https?://|www\.)[^\s\"'<>]+", re.IGNORECASE)
LONG_NUMBER = re.compile(r"\b\d[\d.,/-]*\b")

# The phishing class is one researcher's inbox (data/PROVENANCE.md), so the recipient's
# own name and domain appear only in phishing and identify the class perfectly. They are
# a property of the data source, not of the attack: an organisation deploying this model
# would see its own name here instead. Scrubbed as corpus identity, not as content.
RECIPIENT_IDENTITY = re.compile(r"\b(?:monkey\.org|monkey|jose|nazario)\b", re.IGNORECASE)

# Quoted/forwarded RFC822 header lines: real content, but present in 179 legitimate
# messages against 12 phishing ones, so they lean heavily to one source. Measured with
# this predicate; an earlier comment claimed 86/0, which no definition reproduces.
# Matched by set membership
# on the part before the colon rather than by regex: an explicit name list keeps
# "Reminder: the deadline is tomorrow" intact, and a linear scan cannot backtrack on
# the corpus's 195 KB messages.
QUOTED_HEADER_NAMES = frozenset(
    """received date from to cc bcc reply-to sender return-path message-id in-reply-to
    references subject mime-version user-agent organization precedence delivered-to
    errors-to importance priority thread-topic thread-index""".split()
)
QUOTED_HEADER_PREFIXES = ("content-", "x-", "list-")


# Mailing-list footers sit after a separator rule and are machine-generated: the ILUG
# and Mailman blocks appear in ~29 % of the benign class and in no phishing message, so
# their tokens (`ilug`, `irish`, `maintainer`, the underscore rule) are pure source
# markers. Only a SHORT trailing block counts as a footer; a rule with a long body after
# it is part of the message.
# Either a rule of repeated punctuation (Mailman's underscore line) or the conventional
# "-- " signature delimiter, which is what actually precedes the ILUG footer in most of
# these messages.
FOOTER_DELIMITER = re.compile(r"^\s*(?:([-_=*+~])\1{19,}|--)\s*$")
FOOTER_MAX_LINES = 15

# Mailing-list subject tags, e.g. "[ILUG] ..." or "Re: [ILUG-Social] ...".
BRACKET_TAG = re.compile(r"\[[^\]\n]{1,24}\]")


def _without_trailing_footer(lines: list[str]) -> list[str]:
    for index in range(len(lines) - 1, -1, -1):
        if FOOTER_DELIMITER.match(lines[index]):
            if len(lines) - index - 1 <= FOOTER_MAX_LINES:
                return lines[:index]
            break  # the last rule is not a footer delimiter, so no earlier one is
    return lines


def _is_quoted_header(line: str) -> bool:
    head, separator, _ = line.lstrip("> \t").partition(":")
    if not separator or len(head) > 30 or " " in head:
        return False
    head = head.lower()
    return head in QUOTED_HEADER_NAMES or head.startswith(QUOTED_HEADER_PREFIXES)


def normalize(text: str) -> str:
    """Strip corpus identity and era markers before vectorization.

    Fitting TF-IDF on the raw text learned the corpus, not the attack: the strongest
    weights were the phishing recipient's own address (`jose`, `monkey`, `monkey org`),
    `https` against `http` (2024 against 2003), the literal `2024`, and the hostnames of
    the 2003 mailing lists that make up the benign class. All of those separate the two
    sources perfectly and say nothing about phishing, which `[[FeatureEngineering]]`
    forbids as a dataset-of-origin proxy.

    Addresses, links and numbers are replaced by placeholders rather than deleted, so
    "there is a link here" survives as a token while *which* link does not. The
    structural facts about links stay available through the security features, which
    read the unnormalized text.
    """
    lines = _without_trailing_footer(text.lower().splitlines())
    lines = [line for line in lines if not _is_quoted_header(line)]
    if lines:
        # Line 1 is the subject (src/corpus.py joins subject + body). Mailing lists tag
        # it: "[ILUG] ..." appears in 471 legitimate messages and no phishing ones.
        lines[0] = BRACKET_TAG.sub(" ", lines[0])
    text = "\n".join(lines)
    text = EMAIL_ADDRESS.sub(" emailaddr ", text)
    text = ANY_URL.sub(" urltoken ", text)
    # Deleted, not replaced by a placeholder: only phishing names this recipient at all,
    # so a placeholder's mere presence stayed the strongest weight in the model (+2.42).
    text = RECIPIENT_IDENTITY.sub(" ", text)
    text = LONG_NUMBER.sub(" numtoken ", text)
    return " ".join(text.split())


def rationales() -> dict[str, str]:
    """Feature name -> its security rationale, for the report and for [[Evaluation]]."""
    out = {}
    for name, (_, lift, section) in PATTERN_SPECS.items():
        out[f"pattern:{name}"] = (
            f"Attack pattern measured in VULNERABILITY_ASSESSMENT §{section}, lift {lift}."
        )
    for name, (rationale, lift) in EXTRA_SPECS.items():
        out[name] = rationale if lift is None else f"{rationale} Lift {lift}."
    return out


def security_matrix(frame: pd.DataFrame) -> np.ndarray:
    """Dense feature block, one row per message, columns in `FEATURE_NAMES` order."""
    text = frame["text"]
    columns = [text.str.contains(regex).to_numpy(dtype=float) for regex in COMPILED.values()]
    # Capped: one message with dozens of deceptive anchors should not outweigh the rest
    # of the feature block in a linear model.
    columns.append(
        frame["link_text_mismatch"].clip(upper=MISMATCH_CAP).to_numpy(dtype=float)
    )
    columns.append(text.str.contains(RECIPIENT_IN_URL).to_numpy(dtype=float))
    # log1p keeps word count on the same order of magnitude as TF-IDF weights, which are
    # bounded by 1; a raw count in the hundreds would dominate the linear model.
    columns.append(np.log1p(text.str.split().str.len().to_numpy(dtype=float)))
    matrix = np.column_stack(columns)
    assert matrix.shape[1] == len(FEATURE_NAMES), "feature names and columns disagree"
    return matrix
