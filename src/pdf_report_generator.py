
import os
import re
import pandas as pd
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INPUT_FILE = os.path.join(
    BASE_DIR, "reports", "genai_analysis_results.csv"
)

OUTPUT_FILE = os.path.join(
    BASE_DIR, "reports", "AI_Incident_Analysis_Report.pdf"
)

if not os.path.exists(INPUT_FILE):
    raise FileNotFoundError(
        "GenAI analysis CSV not found. Run genai_analysis.py first."
    )

df = pd.read_csv(INPUT_FILE)

required_columns = [
    "Alert_ID",
    "Capture",
    "Destination_Port",
    "RF_Prediction",
    "Attack_Probability",
    "Assigned_Severity",
    "Priority_Score",
    "AI_Analysis"
]

missing_columns = [
    column for column in required_columns
    if column not in df.columns
]

if missing_columns:
    raise ValueError(f"Missing columns: {missing_columns}")

if df.empty:
    raise ValueError("No incident analysis records found.")


def safe_value(value):
    if pd.isna(value):
        return "Not available"
    return str(value).strip()


def format_ai_analysis(text):
    if not text or text.strip().lower() in ("nan", "none"):
        return [
            Paragraph(
                "AI analysis is not available for this alert.",
                body_style
            )
        ]

    paragraphs = []

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    for line in lines:
        line = line.strip()

        if not line:
            continue

        if re.fullmatch(r"[-*_]{3,}", line):
            continue

        line = escape(line)

        line = re.sub(
            r"\*\*(.+?)\*\*",
            r"<b>\1</b>",
            line
        )

        line = re.sub(
            r"(?<!\*)\*([^*]+)\*(?!\*)",
            r"<i>\1</i>",
            line
        )

        if re.match(r"^#{1,6}\s+", line):
            line = re.sub(r"^#{1,6}\s+", "", line)
            paragraphs.append(
                Paragraph(line, analysis_heading_style)
            )

        elif re.match(r"^\d+[\.\)]\s+", line):
            paragraphs.append(
                Paragraph(
                    line,
                    numbered_style
                )
            )

        elif re.match(r"^[-•]\s+", line):
            line = re.sub(r"^[-•]\s+", "", line)
            paragraphs.append(
                Paragraph(
                    f"&#8226;&nbsp;&nbsp;{line}",
                    bullet_style
                )
            )

        else:
            paragraphs.append(
                Paragraph(line, body_style)
            )

    return paragraphs


styles = getSampleStyleSheet()

title_style = ParagraphStyle(
    "ReportTitle",
    parent=styles["Title"],
    fontName="Helvetica-Bold",
    fontSize=22,
    leading=29,
    alignment=TA_CENTER,
    textColor=colors.HexColor("#17324D"),
    spaceAfter=14
)

subtitle_style = ParagraphStyle(
    "Subtitle",
    parent=styles["Normal"],
    fontSize=10,
    leading=16,
    alignment=TA_CENTER,
    textColor=colors.HexColor("#526477")
)

heading_style = ParagraphStyle(
    "SectionHeading",
    parent=styles["Heading2"],
    fontName="Helvetica-Bold",
    fontSize=14,
    leading=19,
    textColor=colors.HexColor("#17324D"),
    spaceBefore=10,
    spaceAfter=8,
    keepWithNext=True
)

analysis_heading_style = ParagraphStyle(
    "AnalysisHeading",
    parent=styles["Normal"],
    fontName="Helvetica-Bold",
    fontSize=9,
    leading=14,
    textColor=colors.HexColor("#17324D"),
    spaceBefore=5,
    spaceAfter=3
)

body_style = ParagraphStyle(
    "ReportBody",
    parent=styles["BodyText"],
    fontName="Helvetica",
    fontSize=8.8,
    leading=13.5,
    textColor=colors.HexColor("#263746"),
    spaceAfter=6,
    wordWrap="CJK"
)

numbered_style = ParagraphStyle(
    "NumberedList",
    parent=body_style,
    leftIndent=12,
    firstLineIndent=-10,
    spaceAfter=5
)

bullet_style = ParagraphStyle(
    "BulletList",
    parent=body_style,
    leftIndent=12,
    firstLineIndent=-8,
    spaceAfter=5
)

small_style = ParagraphStyle(
    "SmallText",
    parent=styles["Normal"],
    fontSize=8,
    leading=11,
    textColor=colors.HexColor("#526477")
)

story = []

generated_time = datetime.now().strftime(
    "%d %B %Y, %I:%M %p"
)

story.append(Spacer(1, 28 * mm))

story.append(
    Paragraph(
        "CYBERSECURITY INCIDENT REPORT",
        title_style
    )
)

story.append(
    Paragraph(
        "AI-Assisted Log Anomaly Detector & Incident Triage Dashboard",
        subtitle_style
    )
)

story.append(Spacer(1, 15 * mm))

summary_data = [
    ["REPORT INFORMATION", "DETAILS"],
    ["Report Generated", generated_time],
    ["Total Analysed Alerts", str(len(df))],
    ["Analysis Source", "Local GenAI analysis using Ollama"],
    ["Report Type", "AI-Assisted Incident Analysis"]
]

summary_table = Table(
    summary_data,
    colWidths=[55 * mm, 105 * mm],
    repeatRows=1
)

summary_table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#EAF0F5")),
    ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#263746")),
    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
    ("FONTNAME", (1, 1), (1, -1), "Helvetica"),
    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CCD5DE")),
    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ("LEFTPADDING", (0, 0), (-1, -1), 9),
    ("RIGHTPADDING", (0, 0), (-1, -1), 9),
    ("TOPPADDING", (0, 0), (-1, -1), 9),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 9)
]))

story.append(summary_table)
story.append(Spacer(1, 13 * mm))

story.append(
    Paragraph("IMPORTANT SECURITY NOTICE", heading_style)
)

story.append(
    Paragraph(
        "This report contains automated detection results and "
        "AI-generated interpretations. An alert does not confirm "
        "a cyberattack. Machine learning predictions and AI "
        "recommendations are estimates and must be validated by "
        "a qualified human analyst before any security action "
        "is taken.",
        body_style
    )
)

story.append(Spacer(1, 8 * mm))

story.append(
    Paragraph(
        "<b>Assessment distinction:</b> ML-assigned severity "
        "represents the detection system's classification. "
        "AI-suggested severity represents an independent "
        "LLM-generated recommendation. They may differ and "
        "should not be treated as interchangeable.",
        body_style
    )
)

story.append(PageBreak())

story.append(
    Paragraph("INCIDENT ANALYSIS DETAILS", title_style)
)

story.append(
    Paragraph(
        "Individual machine learning detection results and "
        "AI-generated investigation guidance.",
        subtitle_style
    )
)

story.append(Spacer(1, 8 * mm))


for index, row in df.iterrows():

    alert_id = escape(safe_value(row["Alert_ID"]))
    capture = escape(safe_value(row["Capture"]))
    destination_port = escape(safe_value(row["Destination_Port"]))
    prediction = escape(safe_value(row["RF_Prediction"]))
    probability = escape(safe_value(row["Attack_Probability"]))
    severity = escape(safe_value(row["Assigned_Severity"]))
    priority = escape(safe_value(row["Priority_Score"]))

    details = [
        ["DETECTION FIELD", "RESULT"],
        ["Capture", capture],
        ["Destination Port", destination_port],
        ["ML Prediction", prediction],
        ["Estimated RF Attack Score", probability],
        ["ML-assigned Severity", severity],
        ["Priority Score", priority]
    ]

    details_table = Table(
        details,
        colWidths=[55 * mm, 105 * mm],
        repeatRows=1
    )

    details_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (0, -1), colors.HexColor("#EAF0F5")),
        ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#263746")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCD5DE")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6)
    ]))

    incident_heading = Paragraph(
        f"ALERT {alert_id}",
        heading_style
    )

    story.append(
        KeepTogether([
            incident_heading,
            details_table,
            Spacer(1, 5 * mm),
            Paragraph(
                "AI-GENERATED ANALYSIS",
                heading_style
            )
        ])
    )

    analysis = safe_value(row["AI_Analysis"])

    for paragraph in format_ai_analysis(analysis):
        story.append(paragraph)

    story.append(Spacer(1, 9 * mm))


def add_page_number(canvas, document):

    canvas.saveState()

    page_width, page_height = A4

    canvas.setStrokeColor(
        colors.HexColor("#CCD5DE")
    )

    canvas.setLineWidth(0.5)

    canvas.line(
        20 * mm,
        17 * mm,
        page_width - 20 * mm,
        17 * mm
    )

    canvas.setFont("Helvetica", 8)

    canvas.setFillColor(
        colors.HexColor("#526477")
    )

    canvas.drawString(
        20 * mm,
        11 * mm,
        "AI-Assisted Log Anomaly Detector"
    )

    canvas.drawRightString(
        page_width - 20 * mm,
        11 * mm,
        f"Page {document.page}"
    )

    canvas.restoreState()


document = SimpleDocTemplate(
    OUTPUT_FILE,
    pagesize=A4,
    rightMargin=20 * mm,
    leftMargin=20 * mm,
    topMargin=20 * mm,
    bottomMargin=23 * mm,
    title="Cybersecurity Incident Analysis Report",
    author="AI-Assisted Log Anomaly Detector"
)

document.build(
    story,
    onFirstPage=add_page_number,
    onLaterPages=add_page_number
)

print("\nPDF REPORT GENERATED SUCCESSFULLY!")
print(f"Total alerts included: {len(df)}")
print(f"Saved location: {OUTPUT_FILE}")
