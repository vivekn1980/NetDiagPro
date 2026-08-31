import os
import json
import html
import uuid
import datetime
from typing import Dict, Any, Tuple, Optional

from models.case_models import IncidentCase
from reports.utils.filename_sanitizer import FilenameSanitizer
from reports.utils.redaction import SensitiveDataRedactor
from utils.logger import logger

class CaseReportGenerator:
    """
    Generates multi-format incident case packages (HTML, JSON, PDF) from IncidentCase objects.
    """

    @staticmethod
    def generate_all_case_reports(
        case: IncidentCase,
        include_sensitive_data: bool = False,
        output_dir: str = ""
    ) -> Dict[str, Tuple[bool, str]]:
        if not output_dir:
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            output_dir = os.path.join(project_root, "reports_output")

        os.makedirs(output_dir, exist_ok=True)
        now_dt = datetime.datetime.now()
        ts_str = now_dt.strftime("%Y-%m-%d_%H-%M-%S")

        case_dict = case.to_dict(redact_sensitive=not include_sensitive_data)
        safe_target = case.target or "target"

        output_status: Dict[str, Tuple[bool, str]] = {}

        # 1. HTML Case Report
        try:
            html_filename = FilenameSanitizer.sanitize_filename(f"Case_{safe_target}", ts_str, "html")
            html_path = FilenameSanitizer.get_safe_filepath(output_dir, html_filename)
            html_content = CaseReportGenerator.generate_html(case_dict, redacted=not include_sensitive_data)
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            output_status["html"] = (True, html_path)
            logger.info(f"HTML Case Report generated at {html_path}")
        except Exception as e:
            logger.error(f"Failed to generate HTML Case Report: {e}", exc_info=True)
            output_status["html"] = (False, f"HTML generation error: {str(e)}")

        # 2. JSON Case Report
        try:
            json_filename = FilenameSanitizer.sanitize_filename(f"Case_{safe_target}", ts_str, "json")
            json_path = FilenameSanitizer.get_safe_filepath(output_dir, json_filename)
            json_content = json.dumps(case_dict, indent=2, ensure_ascii=False)
            with open(json_path, "w", encoding="utf-8") as f:
                f.write(json_content)
            output_status["json"] = (True, json_path)
            logger.info(f"JSON Case Report generated at {json_path}")
        except Exception as e:
            logger.error(f"Failed to generate JSON Case Report: {e}", exc_info=True)
            output_status["json"] = (False, f"JSON generation error: {str(e)}")

        # 3. PDF Case Report (ReportLab)
        try:
            pdf_filename = FilenameSanitizer.sanitize_filename(f"Case_{safe_target}", ts_str, "pdf")
            pdf_path = FilenameSanitizer.get_safe_filepath(output_dir, pdf_filename)
            CaseReportGenerator.generate_pdf(case_dict, pdf_path, redacted=not include_sensitive_data)
            output_status["pdf"] = (True, pdf_path)
            logger.info(f"PDF Case Report generated at {pdf_path}")
        except Exception as e:
            logger.error(f"Failed to generate PDF Case Report: {e}", exc_info=True)
            output_status["pdf"] = (False, f"PDF generation error: {str(e)}")

        return output_status

    @staticmethod
    def generate_html(case_dict: Dict[str, Any], redacted: bool = True) -> str:
        c_id = html.escape(str(case_dict.get("case_id", "")))
        title = html.escape(str(case_dict.get("title", "Incident Case")))
        target = html.escape(str(case_dict.get("target", "")))
        sev = html.escape(str(case_dict.get("severity", "MEDIUM")))
        state = html.escape(str(case_dict.get("state", "NEW")))
        owner = html.escape(str(case_dict.get("owner", "L1/L2 Incident Engineer")))
        created = html.escape(str(case_dict.get("created_at", "")))
        updated = html.escape(str(case_dict.get("updated_at", "")))

        red_notice = "PRIVACY NOTICE: Sensitive information (Private IPs, MACs, Hostnames) has been redacted." if redacted else "UNREDACTED REPORT: Contains full diagnostic network telemetry."

        lines = [
            "<!DOCTYPE html>",
            "<html>",
            "<head>",
            "  <meta charset='utf-8'/>",
            f"  <title>Incident Case Package — {title}</title>",
            "  <style>",
            "    body { font-family: 'Segoe UI', Arial, sans-serif; background-color: #0F172A; color: #F8FAFC; margin: 20px; padding: 0; }",
            "    .card { background-color: #1E293B; border: 1px solid #334155; border-radius: 8px; padding: 20px; margin-bottom: 20px; }",
            "    h1 { color: #38BDF8; margin-top: 0; font-size: 24px; }",
            "    h2 { color: #10B981; font-size: 18px; margin-top: 0; border-bottom: 1px solid #334155; padding-bottom: 6px; }",
            "    .meta { font-size: 13px; color: #CBD5E1; margin-bottom: 14px; }",
            "    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12px; }",
            "    th { background-color: #0F172A; color: #38BDF8; text-align: left; padding: 8px; border: 1px solid #334155; }",
            "    td { padding: 8px; border: 1px solid #334155; color: #CBD5E1; }",
            "    tr:nth-child(even) { background-color: #162032; }",
            "    .notice { background-color: #1E1B4B; border: 1px solid #4338CA; color: #C7D2FE; padding: 10px; border-radius: 6px; font-size: 12px; margin-bottom: 20px; }",
            "  </style>",
            "</head>",
            "<body>",
            "  <div class='card'>",
            f"    <h1>INCIDENT CASE REPORT: {title}</h1>",
            f"    <div class='notice'>{html.escape(red_notice)}</div>",
            "    <div class='meta'>",
            f"      <b>Case ID:</b> {c_id} | <b>Target:</b> {target} | <b>Severity:</b> {sev} | <b>State:</b> [{state}]<br/>",
            f"      <b>Owner:</b> {owner} | <b>Created:</b> {created} | <b>Updated:</b> {updated}",
            "    </div>",
            "  </div>"
        ]

        # Root Cause Section
        rc = case_dict.get("root_cause", {})
        if rc:
            rc_title = html.escape(str(rc.get("title", "Root Cause Identified")))
            lines.extend([
                "  <div class='card'>",
                "    <h2>ROOT CAUSE ASSESSMENT</h2>",
                f"    <div><b>Primary Cause:</b> {rc_title}</div>",
                "  </div>"
            ])

        # Evidence Chain
        ev_items = case_dict.get("evidence_items", [])
        if ev_items:
            lines.extend([
                "  <div class='card'>",
                f"    <h2>EVIDENCE CHAIN ({len(ev_items)} Items)</h2>",
                "    <table>",
                "      <thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Source</th><th>Title &amp; Description</th></tr></thead>",
                "      <tbody>"
            ])
            for e in ev_items:
                e_ts = html.escape(str(e.get("timestamp", "")))
                e_tp = html.escape(str(e.get("evidence_type", "")))
                e_sev = html.escape(str(e.get("severity", "")))
                e_src = html.escape(str(e.get("source", "")))
                e_ttl = html.escape(str(e.get("title", "")))
                e_desc = html.escape(str(e.get("description", "")))
                lines.append(f"        <tr><td>{e_ts}</td><td>{e_tp}</td><td>{e_sev}</td><td>{e_src}</td><td><b>{e_ttl}</b><br/>{e_desc}</td></tr>")
            lines.append("      </tbody></table></div>")

        # Audit Timeline
        audit_evs = case_dict.get("audit_events", [])
        if audit_evs:
            lines.extend([
                "  <div class='card'>",
                f"    <h2>INVESTIGATION AUDIT TIMELINE ({len(audit_evs)} Events)</h2>",
                "    <table>",
                "      <thead><tr><th>Timestamp</th><th>Event Type</th><th>Actor</th><th>Description Message</th></tr></thead>",
                "      <tbody>"
            ])
            for a in audit_evs:
                a_ts = html.escape(str(a.get("timestamp", "")))
                a_tp = html.escape(str(a.get("event_type", "")))
                a_act = html.escape(str(a.get("actor", "")))
                a_msg = html.escape(str(a.get("message", "")))
                lines.append(f"        <tr><td>{a_ts}</td><td>{a_tp}</td><td>{a_act}</td><td>{a_msg}</td></tr>")
            lines.append("      </tbody></table></div>")

        lines.extend(["</body>", "</html>"])
        return "\n".join(lines)

    @staticmethod
    def generate_pdf(case_dict: Dict[str, Any], output_filepath: str, redacted: bool = True):
        from reportlab.lib.pagesizes import letter
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

        doc = SimpleDocTemplate(output_filepath, pagesize=letter, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=45)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle("CaseTitle", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=colors.HexColor("#0F172A"))
        h2_style = ParagraphStyle("CaseH2", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=colors.HexColor("#0F172A"), spaceBefore=12, spaceAfter=6)
        body_style = ParagraphStyle("CaseBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor("#334155"))

        story = []

        title = str(case_dict.get("title", "Incident Case"))
        c_id = str(case_dict.get("case_id", ""))
        target = str(case_dict.get("target", ""))
        sev = str(case_dict.get("severity", "MEDIUM"))
        state = str(case_dict.get("state", "NEW"))

        story.append(Paragraph(f"Incident Case Report: {title}", title_style))
        story.append(Spacer(1, 6))

        meta_text = f"<b>Case ID:</b> {c_id}<br/><b>Target:</b> {target} | <b>Severity:</b> {sev} | <b>State:</b> [{state}]"
        meta_table = Table([[Paragraph(meta_text, body_style)]], colWidths=[540])
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1F5F9")),
            ("PADDING", (0, 0), (-1, -1), 8),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#CBD5E1")),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 10))

        # Evidence Chain
        ev_items = case_dict.get("evidence_items", [])
        if ev_items:
            story.append(Paragraph(f"Evidence Chain ({len(ev_items)} Items)", h2_style))
            ev_rows = [["Time", "Type", "Source", "Title & Description"]]
            for e in ev_items:
                e_ts = str(e.get("timestamp", ""))
                e_tp = str(e.get("evidence_type", ""))
                e_src = str(e.get("source", ""))
                e_ttl = str(e.get("title", ""))
                e_desc = str(e.get("description", ""))
                cell_txt = f"<b>{e_ttl}</b><br/>{e_desc}"
                ev_rows.append([e_ts, e_tp, e_src, Paragraph(cell_txt, body_style)])

            ev_table = Table(ev_rows, colWidths=[100, 90, 100, 250])
            ev_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 4),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP")
            ]))
            story.append(ev_table)
            story.append(Spacer(1, 12))

        # Audit Events
        audit_evs = case_dict.get("audit_events", [])
        if audit_evs:
            story.append(Paragraph(f"Investigation Audit Timeline ({len(audit_evs)} Events)", h2_style))
            aud_rows = [["Time", "Event Type", "Actor", "Description"]]
            for a in audit_evs:
                a_ts = str(a.get("timestamp", ""))
                a_tp = str(a.get("event_type", ""))
                a_act = str(a.get("actor", ""))
                a_msg = str(a.get("message", ""))
                aud_rows.append([a_ts, a_tp, a_act, Paragraph(a_msg, body_style)])

            aud_table = Table(aud_rows, colWidths=[100, 110, 100, 230])
            aud_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 4),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP")
            ]))
            story.append(aud_table)

        doc.build(story)
