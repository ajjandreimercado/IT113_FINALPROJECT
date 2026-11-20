"""Contract for the fixed-seed train/test split ([[DataPipeline]] invariants)."""

import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import corpus  # noqa: E402


@pytest.fixture
def frame():
    rows = []
    for index in range(200):
        label = 1 if index % 5 == 0 else 0  # 20 % positive, like the real corpus
        rows.append(
            {
                "text": f"message number {index}",
                "label": label,
                "source_file": "fixture",
                "message_id": f"m{index}",
                "subject": f"subject {index}",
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
    assert train["label"].mean() == pytest.approx(overall, abs=0.01)
    assert test["label"].mean() == pytest.approx(overall, abs=0.01)


def test_split_default_holds_out_a_fifth(frame):
    train, test = corpus.split(frame)
    assert len(test) == 40
    assert len(train) == 160


def test_split_seed_changes_the_partition(frame):
    _, default_test = corpus.split(frame)
    _, other_test = corpus.split(frame, seed=7)
    assert set(default_test["message_id"]) != set(other_test["message_id"])
