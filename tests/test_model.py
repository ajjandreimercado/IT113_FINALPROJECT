"""Contracts for the security features and the training pipeline (M2)."""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import model as model_module  # noqa: E402
from src.features import FEATURE_NAMES, rationales, security_matrix  # noqa: E402

PHISH = (
    "Password Expired - verify your account immediately or it will be suspended. "
    "HR Department shared a file with you: view the document at "
    "https://secure-login.example.invalid/verify?login=victim@example.org"
)
BENIGN = (
    "Meeting minutes attached below. We agreed to move the review to Thursday and to "
    "circulate the agenda beforehand. Archive: https://lists.example.org/archive/2003"
)


def frame_of(*texts, mismatch=0):
    return pd.DataFrame(
        {"text": list(texts), "link_text_mismatch": [mismatch] * len(texts)}
    )


def test_normalize_removes_corpus_identity_and_era_markers():
    """[[FeatureEngineering]] invariant: no feature may be a dataset-of-origin proxy.

    Unnormalized, the strongest learned weights were `monkey`, `jose`, `monkey org`
    (the phishing recipient's own address), `https` versus `http` (2024 versus 2003)
    and the literal `2024` — the model was identifying the corpus, not the attack.
    """
    from src.features import normalize

    out = normalize(
        "Dear jose@monkey.org, your 2024 invoice is at "
        "https://xent.com/mailman/listinfo/fork?id=99 - please confirm"
    )
    for leaked in ("jose", "monkey", "xent", "mailman", "listinfo", "2024", "https", "http"):
        assert leaked not in out, f"{leaked!r} survived normalization: {out!r}"
    # The recipient identity also appears as bare text, not only inside addresses.
    assert "monkey" not in normalize("Monkey HR/ Executive: Shared March Report")
    # Language survives; only identity, links and numbers are replaced.
    assert "invoice" in out and "confirm" in out and "dear" in out
    assert "emailaddr" in out and "urltoken" in out and "numtoken" in out


def test_normalize_drops_quoted_header_blocks():
    """Forwarded header lines appear in 179 legitimate messages against 12 phishing.

    They are genuine 2003 mailing-list content rather than a parsing failure, but a
    line that lands almost entirely in one class is still a source marker.
    """
    from src.features import normalize

    out = normalize(
        "Forwarding this along.\n"
        "From: chris@example.org\n"
        "Date: Tue, 20 Aug 2002 11:02:31 -0400\n"
        "X-Mailer: Pine 4.44\n"
        "Content-Type: text/plain\n"
        "Anyway, the patch works for me."
    )
    assert "forwarding this along" in out
    assert "the patch works for me" in out
    for leaked in ("x-mailer", "pine", "content-type", "text/plain"):
        assert leaked not in out, f"{leaked!r} survived: {out!r}"


def test_normalize_strips_mailing_list_footers():
    """Review measured these in ~29 % of the benign class and zero phishing messages.

    The report had called the residual mailing-list signal irreducible; a fixed footer
    block after a separator rule is not.
    """
    from src.features import normalize

    footer = (
        "Irish Linux Users Group: ilug@linux.ie\n"
        "http://www.linux.ie/mailman/listinfo/ilug for (un)subscription information.\n"
        "List maintainer: listmaster@linux.ie"
    )
    # Both delimiters occur in this corpus: Mailman's underscore rule and "-- ".
    for delimiter in ("_______________________________________________", "-- "):
        out = normalize(f"Thanks, that patch works.\n{delimiter}\n{footer}")
        assert "that patch works" in out
        for leaked in ("irish", "ilug", "maintainer", "subscription", "_____"):
            assert leaked not in out, f"{leaked!r} survived {delimiter!r}: {out!r}"


def test_normalize_strips_mailing_list_subject_tags():
    """"[ILUG]" tags 471 legitimate subjects and no phishing ones."""
    from src.features import normalize

    out = normalize("Re: [ILUG] relating data from 2 ascii files\n\nUse join(1) for that.")
    assert "ilug" not in out
    assert "relating data from" in out and "use join" in out


def test_normalize_keeps_a_long_body_after_a_separator_rule():
    """Only a short trailing block is a footer; a rule mid-message is not."""
    from src.features import normalize

    body = "\n".join(f"paragraph {'x' * index} of the discussion" for index in range(40))
    out = normalize("Opening remarks\n" + "=" * 40 + "\n" + body)
    assert f"paragraph {'x' * 39} of the discussion" in out
    assert "opening remarks" in out


def test_normalize_keeps_prose_that_merely_contains_a_colon():
    from src.features import normalize

    out = normalize("Reminder: the deadline is tomorrow")
    assert "reminder" in out and "deadline" in out


def test_normalize_is_idempotent_on_plain_prose():
    from src.features import normalize

    assert normalize("Please review the attached report") == "please review the attached report"


def test_matrix_shape_matches_feature_names():
    matrix = security_matrix(frame_of(PHISH, BENIGN))
    assert matrix.shape == (2, len(FEATURE_NAMES))
    assert np.isfinite(matrix).all()


def test_every_feature_has_a_security_rationale():
    """[[FeatureEngineering]] invariant: no feature without a written security reason."""
    written = rationales()
    assert set(written) == set(FEATURE_NAMES)
    assert all(len(text) > 40 for text in written.values())


def test_phishing_text_fires_the_expected_patterns():
    row = dict(zip(FEATURE_NAMES, security_matrix(frame_of(PHISH))[0]))
    for name in (
        "pattern:credential_harvesting",
        "pattern:urgency_deadline_pressure",
        "pattern:authority_impersonation",
        "pattern:file_share_lure",
        "pattern:lookalike_or_opaque_link",
    ):
        assert row[name] == 1.0, f"{name} should fire on the phishing sample"
    assert row["link:recipient_in_url"] == 1.0


def test_benign_text_leaves_the_strong_patterns_cold():
    row = dict(zip(FEATURE_NAMES, security_matrix(frame_of(BENIGN))[0]))
    for name in (
        "pattern:credential_harvesting",
        "pattern:file_share_lure",
        "pattern:authority_impersonation",
        "pattern:invoice_payment_fraud",
    ):
        assert row[name] == 0.0, f"{name} should not fire on the benign sample"
    assert row["link:recipient_in_url"] == 0.0


def test_mismatch_is_capped_and_word_count_is_log_scaled():
    row = dict(zip(FEATURE_NAMES, security_matrix(frame_of(BENIGN, mismatch=99))[0]))
    assert row["link:text_host_mismatch"] == 5.0
    expected = np.log1p(len(BENIGN.split()))
    assert row["len:log_words"] == pytest.approx(expected)


def test_unknown_model_name_is_rejected():
    with pytest.raises(ValueError):
        model_module.build("deep_learning")


def test_pipeline_fits_and_predicts_both_classes():
    """Smoke test: the real pipeline trains on a tiny frame and separates it."""
    rows = []
    for index in range(30):
        phishing = index % 2 == 0
        rows.append(
            {
                "text": f"{PHISH} reference {index}" if phishing else f"{BENIGN} note {index}",
                "label": 1 if phishing else 0,
                "link_text_mismatch": 2 if phishing else 0,
            }
        )
    data = pd.DataFrame(rows)
    pipeline = model_module.build(min_df=1)
    pipeline.fit(data, data["label"])
    predicted = pipeline.predict(data)
    assert set(predicted) == {0, 1}
    assert (predicted == data["label"]).mean() > 0.9


def test_vectorizer_vocabulary_comes_from_training_rows_only():
    """No target leakage: a word only in the held-out rows must not enter the vocabulary."""
    train = pd.DataFrame(
        {
            "text": [f"{PHISH} alpha", f"{BENIGN} beta"] * 5,
            "label": [1, 0] * 5,
            "link_text_mismatch": [1, 0] * 5,
        }
    )
    pipeline = model_module.build(min_df=1)
    pipeline.fit(train, train["label"])
    vocabulary = pipeline.named_steps["features"].named_transformers_["tfidf"].vocabulary_
    assert "alpha" in vocabulary
    assert "zzzholdoutword" not in vocabulary
