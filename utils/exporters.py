"""CSV and printable executive PDF export helpers."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, Iterable


def findings_to_csv(findings: Iterable[dict[str, Any]]) -> bytes:
    rows = list(findings)
    fields = [
        "finding_id",
        "rule_id",
        "category",
        "severity",
        "weight",
        "cis_control",
        "status",
        "resource_name",
        "arn",
        "account_id",
        "region",
        "detected_at",
        "resolved_by",
    ]
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def executive_pdf(findings: Iterable[dict[str, Any]], posture: dict[str, Any], operator: str) -> bytes:
    """Generate a small, dependency-light PDF report with reportlab."""

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    rows = list(findings)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), rightMargin=12 * mm, leftMargin=12 * mm, topMargin=10 * mm, bottomMargin=10 * mm)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("CloudGuard CSPM — AWS Cloud Security Posture Assessment", styles["Title"]),
        Paragraph(f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')} • Operator: {operator}", styles["Normal"]),
        Spacer(1, 5 * mm),
        Paragraph(f"Posture score: <b>{posture['score']}%</b> ({posture['grade']}) • Open exposures: <b>{posture['open_count']}</b>", styles["Heading2"]),
        Spacer(1, 4 * mm),
    ]
    data = [["Rule", "Severity", "Status", "Resource", "Account", "CIS control", "Title"]]
    data.extend([
        [row.get("rule_id"), row.get("severity"), row.get("status"), row.get("resource_name"), row.get("account_id"), row.get("cis_control"), row.get("title")]
        for row in rows
    ])
    table = Table(data, repeatRows=1, colWidths=[24 * mm, 22 * mm, 24 * mm, 48 * mm, 42 * mm, 24 * mm, 95 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]))
    story.append(table)
    doc.build(story)
    return buffer.getvalue()
