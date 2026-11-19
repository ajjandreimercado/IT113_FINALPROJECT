"""Acquire and load the phishing corpus (M1, [[DataPipeline]]).

Malicious class: Nazario phishing corpus (CC-BY-4.0, hand-classified).
Benign class: SpamAssassin public corpus ham (Apache public corpus).

Only Subject and the message body survive parsing. Every other header is
discarded on purpose: the two classes come from different years, and header
fields (Received chains, MIME versions, X-* scanners) would let a classifier
separate 2003 mail from 2024 mail instead of legitimate mail from phishing.

Standard library only for acquisition and parsing; pandas only for the frame.
"""

from __future__ import annotations

import hashlib
import html
import mailbox
import re
import tarfile
import urllib.request
from email import message_from_bytes
from email.header import decode_header, make_header
from pathlib import Path

import pandas as pd

RAW_DIR = Path("data/raw")
PROCESSED_CSV = Path("data/processed/corpus.csv")

# filename -> (url, label). label 1 = phishing, 0 = legitimate.
SOURCES: dict[str, tuple[str, int]] = {
    "phishing-2024": ("https://monkey.org/~jose/phishing/phishing-2024", 1),
    "20030228_easy_ham_2.tar.bz2": (
        "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham_2.tar.bz2",
        0,
    ),
    "20030228_hard_ham.tar.bz2": (
        "https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2",
        0,
    ),
}

MANIFEST: dict[str, int] = {name: label for name, (_, label) in SOURCES.items()}

# Non-email helper files shipped inside the SpamAssassin tarballs.
SKIP_BASENAMES = {"cmds"}

# Pine/IMAP folders begin with a fake message holding folder bookkeeping.
PSEUDO_SUBJECT = "FOLDER INTERNAL DATA"

COLUMNS = ["text", "label", "source_file", "message_id", "subject"]


def fetch(dest: Path = RAW_DIR) -> dict[str, str]:
    """Download any missing source into `dest`. Returns {filename: sha256}."""
    dest.mkdir(parents=True, exist_ok=True)
    digests = {}
    for name, (url, _) in SOURCES.items():
        path = dest / name
        if not path.exists():
            # Written to a temp name first so an interrupted download is never
            # mistaken for a complete corpus on the next run.
            tmp = path.with_suffix(path.suffix + ".part")
            with urllib.request.urlopen(url, timeout=120) as response, tmp.open("wb") as out:
                while chunk := response.read(1 << 20):
                    out.write(chunk)
            tmp.replace(path)
        digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digests


def _decode(payload: bytes, charset: str | None) -> str:
    for candidate in (charset, "utf-8", "latin-1"):
        if not candidate:
            continue
        try:
            return payload.decode(candidate, errors="replace")
        except LookupError:
            continue
    return payload.decode("latin-1", errors="replace")


LINK_ATTR = re.compile(r"""(?i)(?:href|src)\s*=\s*["']?([^"'\s>]+)""")

# A text/plain part shorter than this fraction of the de-tagged HTML part is
# treated as a decoy rather than as the message. Any threshold separating a
# one-token stub from a multi-kilobyte payload works; 0.4 is deliberately loose.
STUB_PLAIN_RATIO = 0.4


def _strip_html(markup: str) -> str:
    # ponytail: regex de-tagging, not a parser. Enough for bag-of-words features;
    # upgrade to an HTML parser only if M2 needs structural features (forms, nesting).
    without_code = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", markup)
    # Link and image targets are extracted before de-tagging: in HTML phishing the
    # payload lives in href/src, while the visible anchor text says "click here".
    # Dropping them would hide the corpus's most security-relevant feature.
    targets = " ".join(LINK_ATTR.findall(without_code))
    text = re.sub(r"(?s)<[^>]+>", " ", without_code)
    return html.unescape(f"{text}\n{targets}" if targets else text)


def _body(message) -> str:
    plain, markup = None, None
    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_filename():  # attachment, not message text
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        content_type = part.get_content_type()
        if content_type == "text/plain" and plain is None:
            plain = _decode(payload, part.get_content_charset())
        elif content_type == "text/html" and markup is None:
            markup = _decode(payload, part.get_content_charset())
    if plain is not None and markup is not None:
        stripped = _strip_html(markup)
        # multipart/alternative decoy: phishing often ships a one-token text/plain
        # part ("normal", ".") beside the real HTML payload. Preferring the plain
        # part would keep the decoy and discard the message.
        if len(plain.strip()) < STUB_PLAIN_RATIO * len(stripped.strip()):
            return stripped
    if plain is not None:
        return plain
    if markup is not None:
        return _strip_html(markup)
    return ""


def _subject(message) -> str:
    raw = message.get("Subject", "")
    try:
        return str(make_header(decode_header(raw)))
    except (UnicodeDecodeError, ValueError, LookupError):
        return raw


def _extract(message, source_file: str, position: int) -> tuple[dict | None, str | None]:
    """Returns (row, None) or (None, drop_reason)."""
    subject = _subject(message)
    if PSEUDO_SUBJECT in subject:
        return None, "pseudo_message"
    body = _body(message)
    if not body.strip():
        return None, "empty_body"
    message_id = message.get("Message-ID", "").strip().strip("<>").strip()
    return {
        "text": f"{subject}\n\n{body}".strip(),
        "source_file": source_file,
        "message_id": message_id or f"{source_file}#{position}",
        # Kept beside `text` for citation and subject-level stats; `text` already
        # contains it, so model input is unchanged.
        "subject": subject.strip(),
    }, None


def _messages(path: Path):
    """Yield email messages from an mbox file or a SpamAssassin tarball."""
    if "".join(path.suffixes[-2:]) in (".tar.bz2", ".tar.gz") or path.suffix == ".tar":
        with tarfile.open(path, "r:*") as tar:
            for member in sorted(tar.getmembers(), key=lambda m: m.name):
                if not member.isfile() or Path(member.name).name in SKIP_BASENAMES:
                    continue
                handle = tar.extractfile(member)
                if handle is None:
                    continue
                yield message_from_bytes(handle.read())
    else:
        for message in mailbox.mbox(str(path), create=False):
            yield message


def load_report(
    raw_dir: Path = RAW_DIR,
    manifest: dict[str, int] | None = None,
    out: Path | None = None,
) -> tuple[pd.DataFrame, dict[str, int]]:
    """Parse every source in `manifest` into one deduplicated labeled frame.

    Returns the frame and how many messages were dropped, by reason, so the
    assessment can report data-quality defects as measurements.
    """
    manifest = MANIFEST if manifest is None else manifest
    rows = []
    drops = {"pseudo_message": 0, "empty_body": 0, "duplicate_text": 0}
    for source_file in sorted(manifest):
        label = manifest[source_file]
        for position, message in enumerate(_messages(Path(raw_dir) / source_file)):
            row, reason = _extract(message, source_file, position)
            if row is None:
                drops[reason] += 1
                continue
            rows.append({**row, "label": label})

    frame = pd.DataFrame(rows, columns=COLUMNS)
    if not frame.empty:
        duplicated = frame["text"].str.lower().str.split().str.join(" ").duplicated(keep="first")
        drops["duplicate_text"] = int(duplicated.sum())
        frame = frame[~duplicated]
    frame = frame.astype({"label": "int64"}).reset_index(drop=True)

    if out is not None:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        frame.to_csv(out, index=False)
    return frame, drops


def load(
    raw_dir: Path = RAW_DIR,
    manifest: dict[str, int] | None = None,
    out: Path | None = None,
) -> pd.DataFrame:
    """The labeled corpus, without the drop accounting."""
    return load_report(raw_dir, manifest, out)[0]


if __name__ == "__main__":
    digests = fetch()
    for name, digest in digests.items():
        print(f"{name}  sha256={digest}")
    corpus, drops = load_report(out=PROCESSED_CSV)
    print(f"\nrows={len(corpus)}  -> {PROCESSED_CSV}")
    print(corpus.groupby(["label", "source_file"]).size().to_string())
    print(f"dropped: {drops}")
