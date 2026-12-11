"""The submission folder must hold every expected output, under the required name.

The instructor's brief lists four expected outputs. Two of them lived only as markdown
in reports/ for most of this project, which reads fine on GitHub but is not something
that can be handed in. These checks fail if any of them goes missing, is empty, or
drifts from the required filename — the kind of thing that is only ever noticed at the
deadline.
"""

import re
from pathlib import Path

import pytest

from scripts.build_submission import EXPECTED_OUTPUTS, STEM

ROOT = Path(__file__).resolve().parents[1]
SUBMISSION = ROOT / "submission"
GUIDE = SUBMISSION / "SUBMISSION.md"

# Set by the course brief: group_name_subject/course_name_surname1_surname2.
# The literal "group_name" token stays as-is per the human instruction in 00_PROJECT.md.
REQUIRED_STEM = "group_name_IT113_Mercado_Gonzaga"


def test_the_filename_convention_is_the_one_the_course_requires():
    assert STEM == REQUIRED_STEM


@pytest.mark.parametrize("name", EXPECTED_OUTPUTS)
def test_every_expected_output_is_present_and_not_empty(name):
    path = SUBMISSION / name
    assert path.exists(), f"{name} is missing from submission/"
    assert path.stat().st_size > 5 * 1024, f"{name} is only {path.stat().st_size} bytes"
    assert path.name.startswith(REQUIRED_STEM), f"{name} does not follow the naming convention"


def test_every_submitted_pdf_really_is_a_pdf():
    """A rename or a failed build can leave something that is not openable."""
    for name in EXPECTED_OUTPUTS:
        path = SUBMISSION / name
        if path.suffix == ".pdf":
            assert path.read_bytes()[:5] == b"%PDF-", f"{name} is not a PDF"


def test_the_submission_guide_accounts_for_all_four_expected_outputs():
    text = GUIDE.read_text(encoding="utf-8")
    for output in (
        "documented vulnerability assessment",
        "working AI/ML model",
        "analytical report",
        "presentation",
    ):
        assert output.lower() in text.lower(), f"the guide does not mention: {output}"
    # Each file it promises must actually be in the folder beside it.
    promised = set(re.findall(rf"{REQUIRED_STEM}[\w.]*\.(?:pdf|pptx)", text))
    assert promised, "the guide names no deliverable files"
    for name in promised:
        assert (SUBMISSION / name).exists(), f"the guide promises {name}, which is not here"


def test_the_guide_points_at_the_public_repository_for_the_runnable_model():
    """Output 2 is code, so the only way to hand it in is a route to run or read it."""
    text = GUIDE.read_text(encoding="utf-8")
    assert "github.com/ajjandreimercado/IT113_FINALPROJECT" in text
    assert "colab.research.google.com" in text, "no one-click route to run the model"
