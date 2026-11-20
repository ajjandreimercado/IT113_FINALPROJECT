"""Contract tests for the corpus loader.

No network: every test builds its own tiny mbox / tar.bz2 fixture on disk,
in the same shapes the real sources use (Nazario mbox, SpamAssassin tarball).
"""

import sys
import tarfile
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus  # noqa: E402

HEADERS = (
    "Return-Path: <sender@example.invalid>\n"
    "Received: from mx.example.invalid (mx.example.invalid [192.0.2.1])\n"
    "\tby mail.example.invalid with SMTP id abc123\n"
    "Date: Mon, 5 Feb 2024 11:02:31 -0500\n"
    "X-Spam-Status: No, score=0.1\n"
    "MIME-Version: 1.0\n"
)


def plain_message(subject, body, message_id, sender="sender@example.invalid"):
    return (
        f"From {sender} Mon Feb  5 11:02:31 2024\n"
        f"{HEADERS}"
        f"From: {sender}\n"
        f"Subject: {subject}\n"
        f"Message-ID: <{message_id}>\n"
        "Content-Type: text/plain; charset=us-ascii\n"
        "\n"
        f"{body}\n"
    )


def html_only_message(subject, html, message_id):
    return (
        "From sender@example.invalid Mon Feb  5 11:02:31 2024\n"
        f"{HEADERS}"
        "From: sender@example.invalid\n"
        f"Subject: {subject}\n"
        f"Message-ID: <{message_id}>\n"
        "Content-Type: text/html; charset=us-ascii\n"
        "\n"
        f"{html}\n"
    )


def multipart_message(subject, text, html, message_id):
    return (
        "From sender@example.invalid Mon Feb  5 11:02:31 2024\n"
        f"{HEADERS}"
        "From: sender@example.invalid\n"
        f"Subject: {subject}\n"
        f"Message-ID: <{message_id}>\n"
        'Content-Type: multipart/alternative; boundary="BOUND"\n'
        "\n"
        "--BOUND\n"
        "Content-Type: text/plain; charset=us-ascii\n"
        "\n"
        f"{text}\n"
        "--BOUND\n"
        "Content-Type: text/html; charset=us-ascii\n"
        "\n"
        f"{html}\n"
        "--BOUND--\n"
    )


@pytest.fixture
def raw_dir(tmp_path):
    """A raw/ directory holding one mbox (phish) and one tarball (ham)."""
    mbox = tmp_path / "phish-test.mbox"
    mbox.write_text(
        plain_message(
            "Urgent: verify your account",
            "Your account will be suspended. Confirm at http://bad.example.invalid/login",
            "phish-1@example.invalid",
        )
        + plain_message(
            "Payroll update required",
            "Click here to re-enter your payroll credentials.",
            "phish-2@example.invalid",
        )
        + html_only_message(
            "Invoice overdue",
            "<html><body><p>Pay <b>now</b> or service stops.</p></body></html>",
            "phish-3@example.invalid",
        ),
        encoding="utf-8",
    )

    ham_dir = tmp_path / "ham_src" / "easy_ham_2"
    ham_dir.mkdir(parents=True)
    (ham_dir / "0001.aaa").write_text(
        plain_message("Lunch tomorrow", "Are we still on for noon?", "ham-1@example.invalid"),
        encoding="utf-8",
    )
    (ham_dir / "0002.bbb").write_text(
        multipart_message(
            "Weekly newsletter",
            "This week in Python: release notes and talks.",
            "<html><body>This week in Python</body></html>",
            "ham-2@example.invalid",
        ),
        encoding="utf-8",
    )
    # SpamAssassin tarballs ship a non-email `cmds` helper file alongside messages.
    (ham_dir / "cmds").write_text("mv 0001.aaa ../easy_ham_2\n", encoding="utf-8")

    tarball = tmp_path / "ham-test.tar.bz2"
    with tarfile.open(tarball, "w:bz2") as tar:
        tar.add(ham_dir, arcname="easy_ham_2")

    return tmp_path


MANIFEST = {"phish-test.mbox": 1, "ham-test.tar.bz2": 0}


def test_both_classes_present_and_labels_binary(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    assert set(df["label"].unique()) == {0, 1}
    assert df["label"].dtype.kind in "iu"


def test_required_columns_for_citation(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    assert list(df.columns) == [
        "text",
        "label",
        "source_file",
        "message_id",
        "subject",
        "link_text_mismatch",
    ]
    assert df[df["message_id"] == "phish-1@example.invalid"].iloc[0]["subject"] == (
        "Urgent: verify your account"
    )
    assert df["message_id"].notna().all()
    assert (df["message_id"].str.len() > 0).all()
    assert df["source_file"].isin(MANIFEST).all()


def test_headers_are_stripped(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    joined = "\n".join(df["text"])
    for leaked in ("Received:", "Return-Path:", "X-Spam-Status:", "MIME-Version:", "Message-ID:"):
        assert leaked not in joined, f"{leaked} leaked into text"
    # A bare "Date:" would also hand the model the era confound.
    assert "Mon, 5 Feb 2024" not in joined


def test_subject_is_kept(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    assert any("Urgent: verify your account" in t for t in df["text"])
    assert any("Lunch tomorrow" in t for t in df["text"])


def test_html_only_message_is_kept_as_text(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    row = df[df["message_id"] == "phish-3@example.invalid"]
    assert len(row) == 1
    text = row.iloc[0]["text"]
    assert "Pay now or service stops" in " ".join(text.split())
    assert "<b>" not in text


def test_html_link_targets_survive_tag_stripping(raw_dir):
    """The malicious link is the point of a phishing mail — de-tagging must not eat it."""
    mbox = raw_dir / "linky.mbox"
    mbox.write_text(
        html_only_message(
            "Account on hold",
            '<html><body><a href="http://login.secure-paypa1.example.invalid/verify">'
            'Click here to verify</a><img src="http://track.example.invalid/pixel.gif"></body></html>',
            "linky-1@example.invalid",
        ),
        encoding="utf-8",
    )
    text = corpus.load(raw_dir, {"linky.mbox": 1}).iloc[0]["text"]
    assert "login.secure-paypa1.example.invalid/verify" in text
    assert "track.example.invalid/pixel.gif" in text
    assert "Click here to verify" in text
    assert "<a href" not in text


def test_multipart_prefers_plain_text(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    text = df[df["message_id"] == "ham-2@example.invalid"].iloc[0]["text"]
    assert "release notes and talks" in text


def test_stub_plain_part_does_not_hide_the_html_payload(raw_dir):
    """multipart/alternative phishing often ships a one-word text/plain decoy."""
    payload = (
        "<html><body><p>Your Prime membership payment failed. "
        + "Confirm your billing details to avoid interruption. " * 40
        + '<a href="http://billing.prime-renew.example.invalid/verify">Confirm now</a>'
        + "</p></body></html>"
    )
    mbox = raw_dir / "decoy.mbox"
    mbox.write_text(
        multipart_message("Your Prime membership is Renewing", "normal", payload, "decoy-1@example.invalid"),
        encoding="utf-8",
    )
    text = corpus.load(raw_dir, {"decoy.mbox": 1}).iloc[0]["text"]
    assert "Confirm your billing details" in text
    assert "billing.prime-renew.example.invalid/verify" in text
    assert len(text) > 1000


def test_substantive_plain_part_still_wins(raw_dir):
    """The fallback must not fire when text/plain is the real body."""
    body = "Hello, the minutes of yesterday's meeting are below. " * 10
    mbox = raw_dir / "plain-wins.mbox"
    mbox.write_text(
        multipart_message("Meeting minutes", body, f"<html><body>{body}</body></html>", "plain-1@example.invalid"),
        encoding="utf-8",
    )
    text = corpus.load(raw_dir, {"plain-wins.mbox": 1}).iloc[0]["text"]
    assert "<" not in text
    assert text.count("minutes of yesterday") == 10


def test_displayed_host_differing_from_href_is_counted(raw_dir):
    """"Click paypal.com" pointing elsewhere is the classic deceptive-link pattern."""
    mbox = raw_dir / "mismatch.mbox"
    mbox.write_text(
        html_only_message(
            "Account notice",
            '<html><body>'
            '<a href="http://cheap-host.example.invalid/p">www.paypal.com</a>'
            '<a href="https://lists.example.org/archive">lists.example.org</a>'
            '<a href="https://plain.example.net/x">click here</a>'
            "</body></html>",
            "mismatch-1@example.invalid",
        ),
        encoding="utf-8",
    )
    row = corpus.load(raw_dir, {"mismatch.mbox": 1}).iloc[0]
    # Only the first anchor shows a host that disagrees with its target.
    assert row["link_text_mismatch"] == 1


def test_link_mismatch_ignores_parser_artifacts(raw_dir):
    """Review found 98 % of this feature's benign evidence was not deceptive links.

    Three sources of false positives: a query string left on the target host, anchor
    text that is a filename rather than a host, and non-http hrefs like mailto:.
    """
    mbox = raw_dir / "artifacts.mbox"
    mbox.write_text(
        html_only_message(
            "Artifacts",
            "<html><body>"
            # Same host either side; the query string must not make them differ.
            '<a href="http://cnet.com?subject=slim">cnet.com</a>'
            # Anchor text is an attachment name, not a displayed host.
            '<a href="https://files.example.org/d">Annual-Leave-Report-2024.pdf</a>'
            '<a href="https://files.example.org/d">employees.xls</a>'
            # Not a web link at all.
            '<a href="mailto:someone@example.org">example.org</a>'
            '<a href="#section">example.org</a>'
            "</body></html>",
            "artifacts-1@example.invalid",
        ),
        encoding="utf-8",
    )
    assert corpus.load(raw_dir, {"artifacts.mbox": 1}).iloc[0]["link_text_mismatch"] == 0


def test_plain_text_message_has_no_link_mismatch(raw_dir):
    row = corpus.load(raw_dir, MANIFEST)
    assert (row["link_text_mismatch"] >= 0).all()
    plain = row[row["message_id"] == "ham-1@example.invalid"].iloc[0]
    assert plain["link_text_mismatch"] == 0


def test_non_email_helper_files_are_skipped(raw_dir):
    df = corpus.load(raw_dir, MANIFEST)
    assert not df["text"].str.contains("mv 0001.aaa").any()
    assert len(df) == 5  # 3 phish + 2 ham, `cmds` dropped


def test_mailbox_internal_pseudo_message_is_skipped(raw_dir):
    """Pine/IMAP mboxes open with a fake message the real Nazario corpus also carries."""
    mbox = raw_dir / "pseudo.mbox"
    mbox.write_text(
        "From MAILER-DAEMON Sun Jan  5 13:32:06 2025\n"
        "From: Mail System Internal Data <MAILER-DAEMON@monkey.org>\n"
        "Subject: DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA\n"
        "X-IMAP: 1736101925 0000000402\n"
        "\n"
        "This text is part of the internal format of your mail folder.\n"
        "\n"
        + plain_message("Real one", "An actual message body.", "real-1@example.invalid"),
        encoding="utf-8",
    )
    df = corpus.load(raw_dir, {"pseudo.mbox": 1})
    assert len(df) == 1
    assert df.iloc[0]["message_id"] == "real-1@example.invalid"


def test_duplicate_bodies_are_dropped(raw_dir):
    dupe = raw_dir / "phish-test.mbox"
    dupe.write_text(
        dupe.read_text(encoding="utf-8")
        + plain_message(
            "Urgent: verify your account",
            "Your account will be suspended. Confirm at http://bad.example.invalid/login",
            "phish-4@example.invalid",
        ),
        encoding="utf-8",
    )
    df = corpus.load(raw_dir, MANIFEST)
    assert "phish-4@example.invalid" not in set(df["message_id"])
    assert len(df) == 5


def test_empty_bodies_are_dropped(raw_dir):
    mbox = raw_dir / "phish-test.mbox"
    mbox.write_text(
        mbox.read_text(encoding="utf-8")
        + plain_message("", "   \n\n  ", "phish-empty@example.invalid"),
        encoding="utf-8",
    )
    df = corpus.load(raw_dir, MANIFEST)
    assert "phish-empty@example.invalid" not in set(df["message_id"])


def test_load_is_deterministic(raw_dir):
    first = corpus.load(raw_dir, MANIFEST)
    second = corpus.load(raw_dir, MANIFEST)
    pd.testing.assert_frame_equal(first, second)


def test_missing_message_id_gets_a_stable_fallback(raw_dir):
    mbox = raw_dir / "no-id.mbox"
    mbox.write_text(
        "From sender@example.invalid Mon Feb  5 11:02:31 2024\n"
        "From: sender@example.invalid\n"
        "Subject: No identifier here\n"
        "Content-Type: text/plain; charset=us-ascii\n"
        "\n"
        "Body without a Message-ID header.\n",
        encoding="utf-8",
    )
    df = corpus.load(raw_dir, {"no-id.mbox": 1})
    assert len(df) == 1
    assert df.iloc[0]["message_id"] == "no-id.mbox#0"


def test_drops_are_counted_by_reason(raw_dir):
    """Data-quality defects are measured, not estimated (rubric A)."""
    mbox = raw_dir / "phish-test.mbox"
    mbox.write_text(
        mbox.read_text(encoding="utf-8")
        + plain_message("", "  \n ", "drop-empty@example.invalid")
        + plain_message(
            "Urgent: verify your account",
            "Your account will be suspended. Confirm at http://bad.example.invalid/login",
            "drop-dupe@example.invalid",
        )
        + "From MAILER-DAEMON Sun Jan  5 13:32:06 2025\n"
        "From: Mail System Internal Data <MAILER-DAEMON@monkey.org>\n"
        "Subject: DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA\n"
        "\n"
        "Internal bookkeeping.\n",
        encoding="utf-8",
    )
    frame, drops = corpus.load_report(raw_dir, MANIFEST)
    assert drops == {"pseudo_message": 1, "empty_body": 1, "duplicate_text": 1}
    assert len(frame) == 5


def test_frozen_corpus_counts_match_provenance():
    """Guards against silent drift in the real corpus. Skips on a clean checkout:
    data/processed/ is gitignored, so the CSV only exists after a real fetch."""
    csv = Path(__file__).resolve().parents[1] / "data" / "processed" / "corpus.csv"
    if not csv.exists():
        pytest.skip("run `python -m src.corpus` first; data/processed/ is gitignored")
    frame = pd.read_csv(csv, keep_default_na=False)
    counts = frame.groupby(["label", "source_file"]).size().to_dict()
    assert counts == {
        (0, "20030228_easy_ham_2.tar.bz2"): 1389,
        (0, "20030228_hard_ham.tar.bz2"): 250,
        (1, "phishing-2024"): 385,
    }
    assert len(frame) == 2024


def test_csv_is_written_when_out_path_given(raw_dir, tmp_path):
    out = tmp_path / "processed" / "corpus.csv"
    df = corpus.load(raw_dir, MANIFEST, out=out)
    assert out.exists()
    reread = pd.read_csv(out, keep_default_na=False)
    assert len(reread) == len(df)
    assert list(reread.columns) == list(df.columns)
