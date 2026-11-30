"""The walkthrough notebook must stay valid and must not fork the implementation.

Executing it here would cost ~40 seconds in a 5-second suite, so these are the cheap
structural guards: the file still parses, its code still compiles, it carries saved
outputs for a reader who will not run it, and it keeps calling the project's modules
rather than growing a second copy of the pipeline.
"""

import ast
import json
import re
import shutil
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

def test_setup_cell_finds_the_project_by_contents_not_by_folder_name(notebook, tmp_path):
    """The clone is named after the repo and the bundle after our own folder, so the
    setup cell must locate the project by looking for src/corpus.py rather than by
    expecting a name. This failed once on Colab, where the clone arrives as
    IT113_FINALPROJECT and the bundle unpacks as IT113_FINAL_PROJECT.
    """
    setup = "".join(code_cells(notebook)[0]["source"])
    tree = ast.parse(setup)
    definition = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "find_project"
    )
    namespace = {"Path": Path}
    exec(compile(ast.Module([definition], []), "<setup cell>", "exec"), namespace)
    find_project = namespace["find_project"]

    for folder in ("IT113_FINALPROJECT", "IT113_FINAL_PROJECT", "whatever-they-renamed-it"):
        content = tmp_path / folder / "src"
        content.mkdir(parents=True)
        (content / "corpus.py").touch()
        assert find_project(tmp_path) == tmp_path / folder
        shutil.rmtree(tmp_path / folder)

    assert find_project(tmp_path) is None, "must report failure rather than guess"

def test_the_report_reader_points_at_reports_and_figures_that_exist(notebook):
    """The last cell renders our reports inside Colab, naming each one and loading the
    figures they link from disk. A renamed report or a moved figure would leave the
    notebook rendering an exception at the very end of a reader's run, so it is checked
    here instead.
    """
    reader = "".join(code_cells(notebook)[-1]["source"])
    names = re.findall(r'^    "([A-Z_]+)":', reader, re.M)
    assert len(names) == 6, f"expected six reports in the reader, found {names}"

    for name in names:
        report = ROOT / "reports" / f"{name}.md"
        assert report.exists(), f"the reader offers {name}, which is not in reports/"
        for figure in re.findall(r"^!\[[^\]]*\]\(([^)]+)\)", report.read_text(encoding="utf-8"), re.M):
            assert (ROOT / figure).exists(), f"{name}.md links a missing figure: {figure}"

    rendered = ROOT / "reports" / "FINAL_REPORT.md"
    assert rendered.name.replace(".md", "") in reader
    assert "read_report()" in reader, "the cell must actually render one, not just define it"

def test_the_report_reader_drops_each_report_title_block(notebook):
    """read_report starts at the first section, because the notebook's own opening cell
    already gives the title, the course and our names. It finds that point by the
    horizontal rule each report closes its front matter with, so this checks every
    report still has one and that nothing of the front matter survives it.
    """
    reader = "".join(code_cells(notebook)[-1]["source"])
    tree = ast.parse(reader)
    definition = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "body_of"
    )
    namespace: dict = {}
    exec(compile(ast.Module([definition], []), "<reader>", "exec"), namespace)
    body_of = namespace["body_of"]

    for report in sorted((ROOT / "reports").glob("*.md")):
        body = body_of(report.read_text(encoding="utf-8"))
        assert body.startswith("## "), f"{report.name}: body starts {body[:40]!r}"
        for leftover in ("**Course:**", "**Authors:**", "**Institution:**", "**Project:**"):
            assert leftover not in body.split("\n## ")[0], (
                f"{report.name}: front matter survived the trim ({leftover})"
            )
