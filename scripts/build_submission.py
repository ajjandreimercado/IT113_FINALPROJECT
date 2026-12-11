"""Render the deliverables that the instructor's checklist asks for as separate files.

    python -m scripts.build_submission

The analytical report has its own builder (`scripts/build_report.py`). Two of the four
expected outputs exist only as markdown in `reports/`, which is fine to read on GitHub
but is not a thing you can hand in: this renders those to PDF using the *same* markdown
renderer and house style, so there is one renderer in this project rather than two that
can drift apart.

The presentation PDF is not built here: PowerPoint renders the .pptx and that export is
committed beside it, because reportlab cannot lay out slides.
"""

from __future__ import annotations

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.platypus import Image, SimpleDocTemplate, Table

from scripts.build_report import decorate, render, styles

ROOT = Path(__file__).resolve().parents[1]
STEM = "group_name_IT113_Mercado_Gonzaga"
SUBMISSION = ROOT / "submission"

AUTHOR = "Mercado, Gonzaga"
SUBJECT = "IT113 Information Assurance and Security 2 — Final Term Project"

DOCUMENTS = (
    (
        ROOT / "reports" / "VULNERABILITY_ASSESSMENT.md",
        SUBMISSION / f"{STEM}_vulnerability_assessment.pdf",
        "Vulnerability Assessment — Phishing Email Corpus",
    ),
    (
        SUBMISSION / "SUBMISSION.md",
        SUBMISSION / f"{STEM}_submission_guide.pdf",
        "Submission guide — IT113 Final Term Project",
    ),
)


def build(source: Path, out: Path, title: str) -> tuple[int, int]:
    """Render one markdown file to PDF. Returns (tables, figures) for the self-check."""
    sheet = styles()
    out.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(out),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title=title,
        author=AUTHOR,
        subject=SUBJECT,
    )
    story = render(source.read_text(encoding="utf-8"), sheet)
    # Counted before building: document.build() consumes the list.
    counts = (
        sum(1 for item in story if isinstance(item, Table)),
        sum(1 for item in story if isinstance(item, Image)),
    )
    document.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return counts


def main() -> None:
    for source, out, title in DOCUMENTS:
        if not source.exists():
            raise SystemExit(f"Cannot build: {source.relative_to(ROOT)} is missing.")
        tables, figures = build(source, out, title)
        size_kb = out.stat().st_size / 1024
        # A renderer that silently produced an empty document would still write a file.
        assert size_kb > 5, f"{out.name} is only {size_kb:.1f} KB; it is probably empty"
        assert tables, f"{out.name} rendered no tables, which means the markdown was not parsed"
        print(f"wrote {out.relative_to(ROOT)}  ({size_kb:.0f} KB, {tables} tables, {figures} figures)")

    missing = [name for name in EXPECTED_OUTPUTS if not (SUBMISSION / name).exists()]
    if missing:
        print("\nNOT YET IN submission/: " + ", ".join(missing))
    else:
        print("\nAll four expected outputs are present in submission/.")


# What the instructor's brief lists as the expected outputs, in the order it lists them.
EXPECTED_OUTPUTS = (
    f"{STEM}_vulnerability_assessment.pdf",  # 1. documented vulnerability assessment
    f"{STEM}_submission_guide.pdf",          # 2. how to reach and run the working model
    f"{STEM}.pdf",                           # 3. analytical report
    f"{STEM}_presentation.pptx",             # 4. final presentation
    f"{STEM}_presentation.pdf",              #    ... and a copy that opens anywhere
)


if __name__ == "__main__":
    main()
