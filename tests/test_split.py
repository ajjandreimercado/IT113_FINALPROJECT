"""Contract for the campaign-aware fixed-seed split ([[DataPipeline]] invariants)."""

import random
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus  # noqa: E402

VOCABULARY = [f"term{n:03d}" for n in range(400)]


@pytest.fixture
def frame():
    """200 messages, 20 % positive, each a distinct draw from a shared vocabulary.

    Distinct on purpose: if the fixture's messages resembled each other, the campaign
    grouping would collapse them into a few components and the stratification and
    hold-out-size contracts below would be testing the fixture, not the split.
    """
    rows = []
    for index in range(200):
        words = random.Random(index).sample(VOCABULARY, 20)
        rows.append(
            {
                "text": " ".join(words),
                "label": 1 if index % 5 == 0 else 0,
                "source_file": "fixture",
                "message_id": f"m{index}",
                "subject": words[0],
                "link_text_mismatch": 0,
            }
        )
    return pd.DataFrame(rows)


def test_split_is_deterministic(frame):
    first_train, first_test = corpus.split(frame)
    second_train, second_test = corpus.split(frame)
    pd.testing.assert_frame_equal(first_train, second_train)
    pd.testing.assert_frame_equal(first_test, second_test)


def test_split_is_disjoint_and_complete(frame):
    train, test = corpus.split(frame)
    assert set(train["message_id"]).isdisjoint(test["message_id"])
    assert len(train) + len(test) == len(frame)
    assert set(train["message_id"]) | set(test["message_id"]) == set(frame["message_id"])


def test_split_is_stratified(frame):
    train, test = corpus.split(frame)
    overall = frame["label"].mean()
    assert train["label"].mean() == pytest.approx(overall, abs=0.03)
    assert test["label"].mean() == pytest.approx(overall, abs=0.03)


def test_split_holds_out_roughly_a_fifth(frame):
    train, test = corpus.split(frame)
    assert 0.15 <= len(test) / len(frame) <= 0.25


def test_split_seed_changes_the_partition(frame):
    _, default_test = corpus.split(frame)
    _, other_test = corpus.split(frame, seed=7)
    assert set(default_test["message_id"]) != set(other_test["message_id"])


def test_campaign_resends_stay_on_one_side(frame):
    """The finding this split exists for: a resent campaign must not straddle it."""
    resend = (
        "urgent account verification required confirm your credentials at the portal "
        "before the deadline or access will be suspended permanently"
    )
    campaign = pd.DataFrame(
        [
            {
                "text": f"{resend} reference {code}",
                "label": 1,
                "source_file": "fixture",
                "message_id": f"campaign-{code}",
                "subject": "verify",
                "link_text_mismatch": 0,
            }
            for code in ("7781", "7782", "7783", "7784", "7785", "7786")
        ]
    )
    data = pd.concat([frame, campaign], ignore_index=True)
    groups = corpus.campaign_groups(data)
    campaign_rows = data.index[data["message_id"].str.startswith("campaign-")]
    assert len(set(groups[campaign_rows])) == 1, "resends must share one group"

    train, test = corpus.split(data)
    in_train = set(train["message_id"]) & set(campaign["message_id"])
    in_test = set(test["message_id"]) & set(campaign["message_id"])
    assert not (in_train and in_test), "a campaign landed on both sides of the split"


def test_distinct_messages_are_not_grouped_together(frame):
    """The grouping must not collapse the corpus into one component."""
    groups = corpus.campaign_groups(frame)
    assert len(set(groups)) > len(frame) * 0.8
