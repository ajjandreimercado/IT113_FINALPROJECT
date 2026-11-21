"""Render the final report markdown to the submission PDF ([[ProjectReport]]).

Single command:  python -m scripts.build_report

Reads reports/FINAL_REPORT.md and writes
submission/group_name_IT113_Mercado_Gonzaga.pdf — the literal `group_name` token is
required by the submission naming convention, not a placeholder left unfilled.

ponytail: this handles only the markdown subset FINAL_REPORT.md actually uses — headings,
paragraphs, bullet and numbered lists, pipe tables, images, block quotes, fenced code and
horizontal rules. It is not a general markdown parser and should not become one; if the
report ever needs more, the report is the thing to simplify.
"""

from __future__ import annotations

import itertools
import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    Image,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "reports" / "FINAL_REPORT.md"
OUT = ROOT / "submission" / "group_name_IT113_Mercado_Gonzaga.pdf"
FOOTER = "IT113 Final Project — Mercado · Gonzaga — group_name_IT113_Mercado_Gonzaga"

FRAME_WIDTH = A4[0] - 4 * cm


def inline(text: str) -> str:
    """Markdown inline markup -> ReportLab markup, XML-escaped first.

    Escaping precedes conversion so that angle brackets in the source (the report quotes a
    URL containing `<recipient>`) cannot be read as markup, while the tags this function
    adds survive.
    """
    out = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", out)
    out = re.sub(r"(?<![*\w])\*([^*\n]+?)\*(?![*\w])", r"<i>\1</i>", out)
    out = re.sub(r"`([^`]+)`", r'<font face="Courier" size="8.5">\1</font>', out)
    return out


def styles():
    sheet = getSampleStyleSheet()
    sheet["Title"].fontSize = 20
    sheet["Title"].leading = 25
    sheet["Title"].spaceAfter = 10
    sheet.add(
        ParagraphStyle(
            "Body",
            parent=sheet["Normal"],
            fontSize=9.6,
            leading=14,
            spaceAfter=7,
            alignment=TA_JUSTIFY,
        )
    )
    sheet.add(ParagraphStyle("Item", parent=sheet["Body"], leftIndent=14, spaceAfter=3))
    sheet.add(
        ParagraphStyle(
            "Quote",
            parent=sheet["Body"],
            leftIndent=16,
            rightIndent=10,
            fontName="Courier",
            fontSize=8,
            leading=11,
            textColor=colors.HexColor("#333333"),
        )
    )
    sheet.add(ParagraphStyle("Cell", parent=sheet["Normal"], fontSize=8.2, leading=10.5))
    sheet.add(
        ParagraphStyle(
            "CellHead", parent=sheet["Cell"], fontName="Helvetica-Bold", textColor=colors.white
        )
    )
    sheet.add(
        ParagraphStyle(
            "Caption",
            parent=sheet["Normal"],
            fontSize=8.2,
            leading=11,
            spaceBefore=3,
            spaceAfter=10,
            textColor=colors.HexColor("#555555"),
        )
    )
    for name, size, before in (("Heading1", 15, 16), ("Heading2", 12, 12), ("Heading3", 10.5, 10)):
        sheet[name].fontSize = size
        sheet[name].leading = size + 4
        sheet[name].spaceBefore = before
        sheet[name].spaceAfter = 5
        sheet[name].textColor = colors.HexColor("#1a3a5c")
    return sheet


def build_table(rows: list[list[str]], sheet) -> Table:
    header, *body = rows
    data = [[Paragraph(inline(cell), sheet["CellHead"]) for cell in header]]
    data += [[Paragraph(inline(cell), sheet["Cell"]) for cell in row] for row in body]
    columns = len(header)
    # First column carries the row label and is usually the longest; give it more room.
    if columns > 2:
        first = FRAME_WIDTH * 0.34
        widths = [first] + [(FRAME_WIDTH - first) / (columns - 1)] * (columns - 1)
    else:
        widths = [FRAME_WIDTH / columns] * columns
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a3a5c")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f5f8")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#b9c4cf")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    return table


FIGURE_NUMBER = itertools.count(1)


def figure(path: Path, caption: str, sheet) -> list:
    from PIL import Image as PilImage

    with PilImage.open(path) as opened:
        width, height = opened.size
    scaled = min(FRAME_WIDTH * 0.78, width * 0.52)
    return [
        Spacer(1, 6),
        Image(str(path), width=scaled, height=scaled * height / width, hAlign="CENTER"),
        Paragraph(f"<b>Figure {next(FIGURE_NUMBER)}.</b> {inline(caption)}", sheet["Caption"]),
    ]


def render(markdown: str, sheet) -> list:
    story: list = []
    lines = markdown.splitlines()
    index = 0
    seen_rule = False
    paragraph: list[str] = []

    def flush():
        if paragraph:
            story.append(Paragraph(inline(" ".join(paragraph)), sheet["Body"]))
            paragraph.clear()

    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        if not stripped:
            flush()
            index += 1
            continue

        if stripped.startswith("```"):
            flush()
            index += 1
            block = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                block.append(lines[index])
                index += 1
            index += 1
            story.append(Preformatted("\n".join(block), sheet["Code"], maxLineLength=95))
            story.append(Spacer(1, 6))
            continue

        if stripped in ("---", "***", "___"):
            flush()
            # The first rule closes the title block; later ones are section dividers.
            if not seen_rule:
                story.append(PageBreak())
                seen_rule = True
            else:
                story.append(Spacer(1, 4))
                story.append(HRFlowable(width="100%", color=colors.HexColor("#b9c4cf")))
                story.append(Spacer(1, 4))
            index += 1
            continue

        image = re.match(r"!\[(.*?)\]\((.+?)\)", stripped)
        if image:
            flush()
            story.extend(figure(ROOT / image.group(2), image.group(1), sheet))
            index += 1
            continue

        if stripped.startswith("|"):
            flush()
            rows = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                cells = [cell.strip() for cell in lines[index].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", cell) for cell in cells):
                    rows.append(cells)
                index += 1
            if rows:
                story.append(Spacer(1, 4))
                story.append(build_table(rows, sheet))
                story.append(Spacer(1, 9))
            continue

        heading = re.match(r"(#{1,4})\s+(.*)", stripped)
        if heading:
            flush()
            level = len(heading.group(1))
            style = sheet["Title"] if level == 1 else sheet[f"Heading{min(level - 1, 3)}"]
            story.append(Paragraph(inline(heading.group(2)), style))
            continue_index = index + 1
            index = continue_index
            continue

        if stripped.startswith("> "):
            flush()
            story.append(Paragraph(inline(stripped[2:]), sheet["Quote"]))
            index += 1
            continue

        bullet = re.match(r"[-*]\s+(.*)", stripped)
        numbered = re.match(r"(\d+)\.\s+(.*)", stripped)
        if bullet or numbered:
            flush()
            marker = "•" if bullet else f"{numbered.group(1)}."
            body = bullet.group(1) if bullet else numbered.group(2)
            # Continuation lines of a list item are indented in the source.
            while index + 1 < len(lines) and re.match(r"^\s{2,}\S", lines[index + 1]):
                body += " " + lines[index + 1].strip()
                index += 1
            story.append(
                Paragraph(f"{marker}&nbsp;&nbsp;{inline(body)}", sheet["Item"])
            )
            index += 1
            continue

        paragraph.append(stripped)
        index += 1

    flush()
    return story


def decorate(canvas, document) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#777777"))
    canvas.drawString(2 * cm, 1.2 * cm, FOOTER)
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {document.page}")
    canvas.restoreState()


def main() -> None:
    sheet = styles()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    document = SimpleDocTemplate(
        str(OUT),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
        title="AI/ML-Based Vulnerability Assessment and Threat Analysis System",
        author="Mercado, Gonzaga",
        subject="IT113 Information Assurance and Security 2 — Final Term Project",
    )
    story = render(SOURCE.read_text(encoding="utf-8"), sheet)
    # Counted before building: document.build() consumes the list.
    tables = sum(1 for item in story if isinstance(item, Table))
    images = sum(1 for item in story if isinstance(item, Image))
    headings = sum(
        1 for item in story if isinstance(item, Paragraph) and item.style.name.startswith("Heading")
    )
    document.build(
        story,
        onFirstPage=decorate,
        onLaterPages=decorate,
    )

    # Self-check: a truncated or empty render must fail loudly, not ship.
    pages = document.page
    size_kb = OUT.stat().st_size / 1024
    assert pages >= 10, f"report rendered only {pages} pages; the source is longer than that"
    assert size_kb > 150, f"report is only {size_kb:.0f} KB; the figures are probably missing"
    assert images == 4, f"expected 4 figures, rendered {images}"
    assert tables >= 14, f"expected at least 14 tables, rendered {tables}"
    assert headings >= 30, f"expected at least 30 headings, rendered {headings}"
    print(
        f"wrote {OUT.relative_to(ROOT)}  ({pages} pages, {size_kb:.0f} KB, "
        f"{images} figures, {tables} tables)"
    )


if __name__ == "__main__":
    main()
