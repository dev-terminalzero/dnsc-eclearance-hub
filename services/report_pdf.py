"""PDF rendering for the Registrar clearance summary report.

ReportLab is imported lazily inside :func:`build_clearance_pdf` so every other
endpoint keeps working on a host where the optional PDF dependency is missing.
A missing/broken ReportLab surfaces as an exception from this module, and the
API layer falls back to the CSV export instead of failing the request.

The generator is deliberately dependency-light (base-14 fonts only) so no font
files have to be shipped with the repository.
"""

from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence
from xml.sax.saxutils import escape

REPORT_TITLE = "Clearance Summary Report"
REPORT_ORGANIZATION = "Davao del Norte State College (DNSC)"
REPORT_SUBTITLE = "Office of the University Registrar - e-Clearance Hub"
REPORT_COLUMNS = (
    ("#", 26),
    ("Student ID", 68),
    ("Masked ID", 74),
    ("Student Name", 176),
    ("Program", 56),
    ("Yr", 22),
    ("Status", 57),
)

# Defensive ceiling: one request must never try to render an unbounded
# document. Larger exports are truncated with an explicit note in the PDF.
MAX_ROWS = 20000


def _pdf_text(value: Any) -> str:
    """Normalize arbitrary data for ReportLab's base-14 (cp1252) fonts.

    Control characters are replaced with spaces and characters outside the
    WinAnsi range (e.g. CJK glyphs or emoji in a student name) become ``?``
    instead of crashing the renderer mid-document.
    """
    text = "" if value is None else str(value)
    text = "".join(
        " " if (ord(ch) < 32 and ch not in "\n\t") or ord(ch) == 127 else ch
        for ch in text
    )
    return text.encode("cp1252", "replace").decode("cp1252")


def _paragraph_text(value: Any) -> str:
    """Escape text that is going into a ReportLab ``Paragraph`` (mini-HTML)."""
    return escape(_pdf_text(value))


def _count_summary(records: Sequence[Mapping[str, Any]]) -> tuple[int, int, int]:
    total = len(records)
    cleared = sum(1 for r in records if r.get("fully_cleared"))
    return total, cleared, total - cleared


def build_clearance_pdf(
    records: Sequence[Mapping[str, Any]],
    *,
    generated_at: datetime | None = None,
    academic_year: str | None = None,
    semester: str | None = None,
) -> bytes:
    """Render the Registrar clearance summary as a PDF document.

    ``records`` items are the same dictionaries the JSON/CSV/XML exports use
    (``student_id``, ``masked_id``, ``name``, ``program``, ``year_level``,
    ``status``, ``fully_cleared``).
    """
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        LongTable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    generated = generated_at or datetime.now(timezone.utc)
    if generated.tzinfo is None:
        generated = generated.replace(tzinfo=timezone.utc)
    stamp = generated.strftime("%d %B %Y, %H:%M UTC")

    primary = colors.HexColor("#145a32")
    primary_dark = colors.HexColor("#0b3d1f")
    muted = colors.HexColor("#48634e")
    border = colors.HexColor("#cfded2")
    row_alt = colors.HexColor("#f8faf8")
    danger = colors.HexColor("#a92219")
    gold = colors.HexColor("#d4af37")

    title_style = ParagraphStyle(
        "dnscTitle",
        fontName="Helvetica-Bold",
        fontSize=15,
        leading=18,
        textColor=primary,
    )
    org_style = ParagraphStyle(
        "dnscOrg",
        fontName="Helvetica-Bold",
        fontSize=9.5,
        leading=12,
        textColor=primary_dark,
    )
    sub_style = ParagraphStyle(
        "dnscSub",
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
        textColor=muted,
    )
    meta_style = ParagraphStyle(
        "dnscMeta",
        fontName="Helvetica",
        fontSize=8,
        leading=10.5,
        textColor=muted,
    )
    head_style = ParagraphStyle(
        "dnscHead",
        fontName="Helvetica-Bold",
        fontSize=8,
        leading=9.5,
        textColor=colors.white,
    )
    cell_style = ParagraphStyle(
        "dnscCell", fontName="Helvetica", fontSize=7.8, leading=9.2
    )
    cell_bold = ParagraphStyle(
        "dnscCellBold", fontName="Helvetica-Bold", fontSize=7.8, leading=9.2
    )
    status_cleared = ParagraphStyle(
        "dnscCleared",
        fontName="Helvetica-Bold",
        fontSize=7.8,
        leading=9.2,
        textColor=primary,
    )
    status_hold = ParagraphStyle(
        "dnscHold",
        fontName="Helvetica-Bold",
        fontSize=7.8,
        leading=9.2,
        textColor=danger,
    )

    total, cleared_count, hold_count = _count_summary(records)
    visible_rows = list(records[:MAX_ROWS])
    truncated = total > len(visible_rows)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title=f"DNSC {REPORT_TITLE}",
        author="DNSC e-Clearance Hub",
        subject="Student clearance status per office",
        creator="DNSC e-Clearance Hub",
    )

    story: list[Any] = []
    story.append(Paragraph(_paragraph_text(REPORT_ORGANIZATION), org_style))
    story.append(Paragraph(_paragraph_text(REPORT_SUBTITLE), sub_style))
    story.append(Spacer(1, 6))
    story.append(Paragraph(_paragraph_text(REPORT_TITLE), title_style))
    story.append(Spacer(1, 2))

    period_bits = []
    if academic_year:
        period_bits.append(f"A.Y. {academic_year}")
    if semester:
        period_bits.append(semester)
    period_bits.append(f"Generated {stamp}")
    story.append(Paragraph(_paragraph_text("  |  ".join(period_bits)), meta_style))
    story.append(Spacer(1, 8))

    summary_table = Table(
        [
            [
                Paragraph("<b>Total students</b>", cell_style),
                Paragraph("<b>Fully cleared</b>", cell_style),
                Paragraph("<b>With holds</b>", cell_style),
            ],
            [
                Paragraph(str(total), cell_bold),
                Paragraph(str(cleared_count), cell_bold),
                Paragraph(str(hold_count), cell_bold),
            ],
        ],
        colWidths=[52 * mm, 52 * mm, 52 * mm],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), row_alt),
                ("BOX", (0, 0), (-1, -1), 0.5, border),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, border),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LINEBEFORE", (0, 0), (0, -1), 2, gold),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 10))

    header = [Paragraph(_paragraph_text(label), head_style) for label, _ in REPORT_COLUMNS]
    table_data: list[list[Any]] = [header]
    for index, record in enumerate(visible_rows, start=1):
        status_text = "CLEARED" if record.get("fully_cleared") else "HOLD"
        table_data.append(
            [
                Paragraph(str(index), cell_style),
                Paragraph(_paragraph_text(record.get("student_id", "")), cell_style),
                Paragraph(_paragraph_text(record.get("masked_id", "")), cell_style),
                Paragraph(_paragraph_text(record.get("name", "")), cell_style),
                Paragraph(_paragraph_text(record.get("program", "")), cell_style),
                Paragraph(_paragraph_text(record.get("year_level", "")), cell_style),
                Paragraph(
                    status_text,
                    status_cleared if record.get("fully_cleared") else status_hold,
                ),
            ]
        )

    if len(table_data) == 1:
        table_data.append(
            [
                Paragraph("No student records found.", cell_style),
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        )

    report_table = LongTable(
        table_data,
        colWidths=[width for _, width in REPORT_COLUMNS],
        repeatRows=1,
    )
    report_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), primary),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, row_alt]),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    story.append(report_table)

    if truncated:
        story.append(Spacer(1, 6))
        story.append(
            Paragraph(
                _paragraph_text(
                    f"Showing the first {len(visible_rows)} of {total} records. "
                    "Use format=csv for the complete dataset."
                ),
                meta_style,
            )
        )

    story.append(Spacer(1, 14))
    story.append(
        Paragraph(
            _paragraph_text(
                "This report is generated from the live e-Clearance Hub database. "
                "A student is cleared only when all four offices "
                "(Registrar, Library, Accounting, OSA) report CLEARED."
            ),
            meta_style,
        )
    )
    story.append(Spacer(1, 16))
    signature = Table(
        [
            [
                Paragraph("Prepared by (Registrar's Office):", cell_style),
                Paragraph("Verified by (Authorized Signatory):", cell_style),
            ],
            [
                Paragraph("________________________", cell_style),
                Paragraph("________________________", cell_style),
            ],
        ],
        colWidths=[78 * mm, 78 * mm],
    )
    signature.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    story.append(signature)

    def _decorate_page(canvas, document) -> None:
        canvas.saveState()
        canvas.setStrokeColor(gold)
        canvas.setLineWidth(1.5)
        canvas.line(
            document.leftMargin,
            14 * mm,
            A4[0] - document.rightMargin,
            14 * mm,
        )
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(muted)
        canvas.drawString(
            document.leftMargin,
            10 * mm,
            _pdf_text(f"{REPORT_ORGANIZATION} - {REPORT_TITLE}"),
        )
        canvas.drawRightString(
            A4[0] - document.rightMargin,
            10 * mm,
            f"Page {document.page}",
        )
        canvas.restoreState()

    doc.build(story, onFirstPage=_decorate_page, onLaterPages=_decorate_page)
    return buffer.getvalue()
