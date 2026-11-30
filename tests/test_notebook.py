"""The walkthrough notebook must stay valid and must not fork the implementation.

Executing it here would cost ~40 seconds in a 5-second suite, so these are the cheap
structural guards: the file still parses, its code still compiles, it carries saved
outputs for a reader who will not run it, and it keeps calling the project's modules
rather than growing a second copy of the pipeline.
"""

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NOTEBOOK = ROOT / "notebooks" / "IT113_walkthrough.ipynb"


@pytest.fixture(scope="module")
def notebook():
    if not NOTEBOOK.exists():
        pytest.skip("notebook not present")
    return json.loads(NOTEBOOK.read_text(encoding="utf-8"))


def code_cells(notebook):
    return [c for c in notebook["cells"] if c["cell_type"] == "code"]


def test_notebook_parses_and_every_code_cell_compiles(notebook):
    for index, cell in enumerate(code_cells(notebook)):
        source = "".join(cell["source"])
        compile(source, f"<cell {index}>", "exec")


def test_notebook_ships_with_its_outputs(notebook):
    """A grader who only reads it should still see the results."""
    cells = code_cells(notebook)
    assert cells, "no code cells"
    assert all(cell["execution_count"] for cell in cells), "some cells were never run"
    assert all(cell["outputs"] for cell in cells), "some cells carry no saved output"


def test_notebook_has_no_saved_errors(notebook):
    failures = [
        output.get("evalue")
        for cell in code_cells(notebook)
        for output in cell["outputs"]
        if output.get("output_type") == "error"
    ]
    assert not failures, f"notebook was saved with errors: {failures}"


def test_notebook_calls_the_project_rather_than_reimplementing_it(notebook):
    source = "\n".join("".join(c["source"]) for c in code_cells(notebook))
    assert "from src import corpus" in source
    assert "model_module.build(" in source, "the notebook must build the real pipeline"
    # Signs of a second implementation growing inside the notebook.
    for forbidden in ("LogisticRegression(", "TfidfVectorizer(", "train_test_split("):
        assert forbidden not in source, f"{forbidden} belongs in src/, not the notebook"


def test_notebook_is_self_contained_and_portable(notebook):
    source = "\n".join("".join(c["source"]) for c in code_cells(notebook))
    assert "pip install" not in source, "dependencies belong in requirements.txt"
    assert "C:\\" not in source and "/Users/" not in source, "no absolute paths"
