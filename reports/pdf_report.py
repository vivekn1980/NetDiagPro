from typing import Dict, Any, List
import io

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.pdfgen import canvas

from reports.report_data import ReportData

class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas for dynamic total page count ('Page X of Y') and footer branding.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_number(num_pages)
            super().showPage()
        super().save()

    def draw_page_number(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 9)
        self.setFillColor(colors.HexColor("#64748B"))

        page_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(612 - 36, 20, page_text)
        self.drawString(36, 20, "NetDiagPro — Standalone Portable Network Diagnostic Tool")
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(36, 32, 612 - 36, 32)
        self.restoreState()


class PDFReportGenerator:
    """
    Generates a portable vector PDF diagnostic report using ReportLab Flowables.
    No HTML tags, no web browser, no external binary dependencies.
    Includes Phase 6 Incident Timeline, Sub-Phase 6D Historical Session Delta Analysis,
    Sub-Phase 6E Deep DNS & Resolver Comparison, Sub-Phase 6F Cross-Layer Incident Correlation,
    and Sub-Phase 6G Advanced Root-Cause Intelligence.
    """

    @staticmethod
    def generate(report_data: ReportData, output_filename_or_stream):
        meta = report_data.metadata
        target = report_data.target
        analysis = report_data.analysis
        tests = report_data.test_results
        timeline = report_data.timeline
        hist = report_data.historical_comparison
        inc = report_data.incident_assessment
        rci = report_data.root_cause_intelligence
        inv = report_data.incident_investigation


        doc = SimpleDocTemplate(
            output_filename_or_stream,
            pagesize=letter,
            leftMargin=36,
            rightMargin=36,
            topMargin=36,
            bottomMargin=45
        )

        styles = getSampleStyleSheet()

        # Custom Styles
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.HexColor("#0F172A")
        )
        subtitle_style = ParagraphStyle(
            "DocSubtitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=11,
            leading=14,
            textColor=colors.HexColor("#0284C7")
        )
        h2_style = ParagraphStyle(
            "SectionH2",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=colors.HexColor("#0F172A"),
            spaceBefore=14,
            spaceAfter=6
        )
        body_style = ParagraphStyle(
            "BodyDark",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor("#334155")
        )
        mono_style = ParagraphStyle(
            "MonoCode",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8,
            leading=10,
            textColor=colors.HexColor("#1E293B")
        )

        story = []

        # Cover Header
        story.append(Paragraph("NetDiagPro Diagnostic Report", title_style))
        raw_target = str(target.get("raw_input", ""))
        hostname = str(target.get("hostname", ""))
        port = str(target.get("port", 443))
        story.append(Paragraph(f"Target: <b>{raw_target}</b> ({hostname}:{port})", subtitle_style))
        story.append(Spacer(1, 10))

        # Metadata Table
        meta_table_data = [
            [
                Paragraph(f"<b>Report ID:</b> {meta.report_id}", body_style),
                Paragraph(f"<b>Generated:</b> {meta.generated_timestamp}", body_style),
                Paragraph(f"<b>Schema:</b> v{meta.report_schema_version}", body_style)
            ]
        ]
        meta_table = Table(meta_table_data, colWidths=[200, 200, 140])
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE")
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 14))

        # Executive Health Score Box
        score = analysis.get("health_score", 100)
        overall_status = str(analysis.get("overall_status", "HEALTHY"))

        if score >= 90:
            score_bg = colors.HexColor("#DCFCE7")
            score_fg = colors.HexColor("#166534")
        elif score >= 70:
            score_bg = colors.HexColor("#FEF3C7")
            score_fg = colors.HexColor("#92400E")
        else:
            score_bg = colors.HexColor("#FEE2E2")
            score_fg = colors.HexColor("#991B1B")

        score_box_data = [
            [
                Paragraph("<font size='10'><b>OVERALL NETWORK HEALTH SCORE</b></font>", body_style),
                Paragraph(f"<font size='18'><b>{score} / 100</b></font>", ParagraphStyle("ScoreFont", parent=body_style, textColor=score_fg)),
                Paragraph(f"<b>[ {overall_status} ]</b>", ParagraphStyle("StatusFont", parent=body_style, textColor=score_fg))
            ]
        ]
        score_table = Table(score_box_data, colWidths=[220, 160, 160])
        score_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), score_bg),
            ("PADDING", (0, 0), (-1, -1), 10),
            ("BOX", (0, 0), (-1, -1), 1, score_fg),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (-1, -1), "CENTER")
        ]))
        story.append(score_table)
        story.append(Spacer(1, 14))

        # Sub-Phase 6G: Root-Cause Intelligence Section
        if rci and isinstance(rci, dict):
            story.append(Paragraph("Root-Cause Intelligence & Explainable Reasoning", h2_style))
            prc = rci.get("primary_root_cause", {})
            r_title = str(prc.get("title", "All Network Layers Healthy"))
            r_conf = str(rci.get("primary_confidence", "HIGH"))
            narrative = str(rci.get("incident_narrative", ""))

            rci_box_text = f"<b>PRIMARY ROOT CAUSE: {r_title}</b><br/>"
            rci_box_text += f"<font color='#0284C7'>Refined Confidence: {r_conf}</font><br/><br/>"
            rci_box_text += f"<b>Narrative Summary:</b><br/>{narrative}"

            rci_table = Table([[Paragraph(rci_box_text.replace('\n', '<br/>'), body_style)]], colWidths=[540])
            rci_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0F9FF")),
                ("PADDING", (0, 0), (-1, -1), 10),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#0284C7")),
            ]))
            story.append(rci_table)
            story.append(Spacer(1, 14))

            rem_plan = rci.get("remediation_plan", [])
            if rem_plan:
                story.append(Paragraph("Prioritized Remediation Plan", h2_style))
                rem_rows = [["Prio", "Action & Reason", "Expected Effect & Verification"]]
                for step in rem_plan:
                    sp_p = str(step.get("priority", "P2"))
                    sp_act = str(step.get("action", ""))
                    sp_rsn = str(step.get("reason", ""))
                    sp_eff = str(step.get("expected_effect", ""))
                    sp_ver = str(step.get("verification_step", ""))
                    col1 = f"<b>{sp_act}</b><br/><font color='#64748B'>Reason: {sp_rsn}</font>"
                    col2 = f"{sp_eff}<br/><font color='#0284C7'>Verify: {sp_ver}</font>"
                    rem_rows.append([sp_p, Paragraph(col1, body_style), Paragraph(col2, body_style)])

                rem_table = Table(rem_rows, colWidths=[40, 260, 240])
                rem_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(rem_table)
                story.append(Spacer(1, 14))

        # Sub-Phase 6H: Incident Investigation Workspace Section
        if inv and isinstance(inv, dict):
            story.append(Paragraph("Production Incident Investigation Workspace", h2_style))
            inv_id = str(inv.get("investigation_id", ""))
            inv_st = str(inv.get("state", ""))
            inv_ver = str(inv.get("verification_status", "UNVERIFIED"))
            inv_conf = str(inv.get("confidence", "HIGH"))

            inv_box_text = f"<b>INVESTIGATION ID: {inv_id}</b><br/>"
            inv_box_text += f"<font color='#0284C7'>State: [{inv_st}] | Verification: {inv_ver} | Confidence: {inv_conf}</font>"

            inv_table = Table([[Paragraph(inv_box_text, body_style)]], colWidths=[540])
            inv_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#DCFCE7")),
                ("PADDING", (0, 0), (-1, -1), 8),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#166534")),
            ]))
            story.append(inv_table)
            story.append(Spacer(1, 10))

            steps_list = inv.get("investigation_steps", [])
            if steps_list:
                story.append(Paragraph("Recommended Investigation Checklist", h2_style))
                step_rows = [["Seq", "Prio", "Step & Reason", "Status", "Verification"]]
                for st in steps_list:
                    s_seq = str(st.get("sequence", 1))
                    s_prio = str(st.get("priority", "P2"))
                    s_ttl = str(st.get("title", ""))
                    s_rsn = str(st.get("reason", ""))
                    s_stat = str(st.get("status", "PENDING"))
                    s_ver = str(st.get("verification_method", ""))
                    col1 = f"<b>{s_ttl}</b><br/><font color='#64748B'>Reason: {s_rsn}</font>"
                    step_rows.append([s_seq, s_prio, Paragraph(col1, body_style), s_stat, Paragraph(s_ver, mono_style)])

                s_table = Table(step_rows, colWidths=[30, 35, 235, 80, 160])
                s_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(s_table)
                story.append(Spacer(1, 14))

        # Sub-Phase 6J: Incident Knowledge & Remediation Intelligence Section
        kn_recs = getattr(report_data, "knowledge_recommendations", [])
        sim_matches = getattr(report_data, "similar_incidents", [])

        if kn_recs or sim_matches:
            story.append(Paragraph("Incident Knowledge & Remediation Intelligence", h2_style))

            if kn_recs:
                story.append(Paragraph("Prioritized Remediation Actions", h3_style))
                kn_rows = [["Priority", "Action & Description", "Expected Effect", "Verification"]]
                for r in kn_recs:
                    r_prio = str(r.get("priority", "P2"))
                    r_ttl = str(r.get("title", ""))
                    r_desc = str(r.get("description", ""))
                    r_eff = str(r.get("expected_effect", ""))
                    r_ver = str(r.get("verification_command", ""))
                    col1 = f"<b>{r_ttl}</b><br/><font color='#64748B'>{r_desc}</font>"
                    kn_rows.append([r_prio, Paragraph(col1, body_style), Paragraph(r_eff, body_style), Paragraph(r_ver, mono_style)])

                kn_table = Table(kn_rows, colWidths=[45, 215, 140, 140])
                kn_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(kn_table)
                story.append(Spacer(1, 10))

            if sim_matches:
                story.append(Paragraph("Similar Historical Incidents", h3_style))
                sim_rows = [["Match %", "Pattern Title", "Category", "Matched Evidence"]]
                for m in sim_matches:
                    m_pat = m.get("pattern", {}) if isinstance(m, dict) else {}
                    m_score = f"{m.get('similarity_score', 0.0)}%"
                    m_ttl = str(m_pat.get("title", "Pattern") if isinstance(m_pat, dict) else "Pattern")
                    m_cat = str(m_pat.get("category", "GENERAL") if isinstance(m_pat, dict) else "GENERAL")
                    m_ev = ", ".join(m.get("matched_evidence", []))
                    sim_rows.append([m_score, Paragraph(f"<b>{m_ttl}</b>", body_style), m_cat, Paragraph(m_ev, body_style)])

                sim_table = Table(sim_rows, colWidths=[55, 205, 100, 180])
                sim_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(sim_table)
                story.append(Spacer(1, 14))

                story.append(Spacer(1, 14))


        # Sub-Phase 6F: Cross-Layer Incident Assessment Section (Fallback)
        elif inc and isinstance(inc, dict):
            story.append(Paragraph("Cross-Layer Incident Assessment", h2_style))
            i_title = str(inc.get("title", "All Network Layers Healthy"))
            i_sev = str(inc.get("severity", "INFO"))
            i_cat = str(inc.get("primary_category", "UNKNOWN"))
            i_conf = str(inc.get("confidence", "HIGH"))
            i_layers = ", ".join(inc.get("affected_layers", []))

            inc_box_text = f"<b>PRIMARY ROOT CAUSE: {i_title}</b><br/>"
            inc_box_text += f"<font color='#64748B'>Severity: {i_sev} | Category: {i_cat} | Confidence: {i_conf} | Affected Layers: {i_layers}</font><br/><br/>"

            prc = inc.get("primary_root_cause")
            if prc and isinstance(prc, dict):
                inc_box_text += f"<b>Evidence Chain & Explanation:</b> {prc.get('explanation', '')}"

            inc_table = Table([[Paragraph(inc_box_text, body_style)]], colWidths=[540])
            inc_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF3C7")),
                ("PADDING", (0, 0), (-1, -1), 10),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#D97706")),
            ]))
            story.append(inc_table)
            story.append(Spacer(1, 14))

        # Primary Finding & Inferences (Fallback if incident model empty)
        elif pf := analysis.get("primary_finding"):
            if isinstance(pf, dict):
                story.append(Paragraph("Primary Diagnostic Finding", h2_style))
                pf_title = str(pf.get("title", ""))
                pf_cat = str(pf.get("category", ""))
                pf_conf = str(analysis.get("confidence", "HIGH"))
                pf_inf = str(pf.get("inference", {}).get("statement", "") if isinstance(pf.get("inference"), dict) else str(pf.get("inference", "")))

                finding_text = f"<b>LIKELY ISSUE: {pf_title}</b><br/>"
                finding_text += f"<font color='#64748B'>Category: {pf_cat} | Confidence: {pf_conf}</font><br/><br/>"
                finding_text += f"<b>Inference:</b> {pf_inf}"

                pf_table = Table([[Paragraph(finding_text, body_style)]], colWidths=[540])
                pf_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FEF3C7")),
                    ("PADDING", (0, 0), (-1, -1), 10),
                    ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#D97706")),
                ]))
                story.append(pf_table)
                story.append(Spacer(1, 14))

        # Sub-Phase 6E: Deep DNS & Resolver Comparison Section
        deep_dns_test = next((t for t in tests if t.get("test_name") == "Deep DNS Diagnostics"), None)
        if deep_dns_test and isinstance(deep_dns_test.get("metrics"), dict):
            story.append(Paragraph("Deep DNS Diagnostics & Resolver Comparison", h2_style))
            dm = deep_dns_test.get("metrics", {})
            sys_dns = str(dm.get("system_resolver", "Unknown"))
            cons_st = str(dm.get("consistency_status", "UNKNOWN"))
            story.append(Paragraph(f"<b>System Resolver:</b> {sys_dns} | <b>Consistency Status:</b> {cons_st}", body_style))
            story.append(Spacer(1, 6))

            comparisons = dm.get("resolver_comparisons", [])
            if comparisons:
                comp = comparisons[0]
                dns_rows = [["Resolver", "Address", "Status", "Latency", "Resolved Answers"]]
                for r in comp.get("resolver_results", []):
                    r_name = str(r.get("resolver_name", ""))
                    r_addr = str(r.get("resolver_address", ""))
                    r_stat = str(r.get("status", ""))
                    r_lat = f"{float(r.get('response_time_ms', 0)):.0f} ms"
                    r_ans = ", ".join(r.get("answers", []))
                    dns_rows.append([
                        Paragraph(f"<b>{r_name}</b>", body_style),
                        r_addr,
                        r_stat,
                        r_lat,
                        Paragraph(r_ans, body_style)
                    ])

                dns_table = Table(dns_rows, colWidths=[90, 100, 70, 70, 210])
                dns_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(dns_table)
                story.append(Spacer(1, 14))

        # Sub-Phase 6D: Historical Session Comparison Section
        if hist and isinstance(hist, dict):
            story.append(Paragraph("Historical Session Comparison", h2_style))
            curr_hs = hist.get("current_health_score", 100)
            prev_hs = hist.get("previous_health_score", 100)
            hs_delta = hist.get("health_score_delta", 0)
            summary_txt = str(hist.get("summary", ""))

            story.append(Paragraph(f"<b>Health Score Shift:</b> Previous: {prev_hs} → Current: <b>{curr_hs}</b> (Delta: {hs_delta})<br/><i>{summary_txt}</i>", body_style))
            story.append(Spacer(1, 6))

            deltas = hist.get("metric_deltas", [])
            if deltas:
                hist_rows = [["Metric Name", "Previous", "Current", "Change %", "Status"]]
                for m in deltas:
                    m_name = str(m.get("metric_name", ""))
                    m_prev = str(m.get("previous_value", "--"))
                    m_curr = str(m.get("current_value", "--"))
                    m_pct = m.get("percentage_delta")
                    m_pct_str = f"{'+' if m_pct and m_pct > 0 else ''}{m_pct:.0f}%" if m_pct is not None else "—"
                    m_dir = str(m.get("direction", "UNCHANGED"))

                    hist_rows.append([
                        Paragraph(f"<b>{m_name}</b>", body_style),
                        m_prev,
                        m_curr,
                        m_pct_str,
                        m_dir
                    ])

                h_table = Table(hist_rows, colWidths=[150, 90, 90, 90, 120])
                h_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP")
                ]))
                story.append(h_table)
                story.append(Spacer(1, 14))

        # Incident Execution Timeline (Phase 6C)
        if timeline:
            story.append(Paragraph("Incident Execution Timeline", h2_style))
            timeline_rows = [["Timestamp", "Sev", "Event Type", "Module / Target", "Details / Message"]]
            for evt in timeline[:25]:
                ts = str(evt.get("timestamp", ""))
                sev = str(evt.get("severity", "INFO"))
                tp = str(evt.get("event_type", ""))
                name = str(evt.get("test_name", ""))
                msg = str(evt.get("message", ""))
                timeline_rows.append([
                    ts,
                    sev,
                    tp,
                    Paragraph(f"<b>{name or 'System'}</b>", body_style),
                    Paragraph(msg, body_style)
                ])
            tl_table = Table(timeline_rows, colWidths=[85, 45, 110, 110, 190])
            tl_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP")
            ]))
            story.append(tl_table)
            story.append(Spacer(1, 14))

        # Diagnostic Test Results Summary Table
        story.append(Paragraph("Diagnostic Test Suite Results", h2_style))
        table_rows = [["Test Name", "Status", "Duration", "Summary"]]
        for t in tests:
            t_name = str(t.get("test_name", ""))
            t_stat = str(t.get("status", "SKIPPED"))
            t_dur = f"{float(t.get('duration', 0.0)):.2f} s"
            t_sum = str(t.get("summary", ""))

            table_rows.append([
                Paragraph(f"<b>{t_name}</b>", body_style),
                t_stat,
                t_dur,
                Paragraph(t_sum, body_style)
            ])

        test_table = Table(table_rows, colWidths=[150, 70, 70, 250])
        test_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))
        story.append(test_table)
        story.append(Spacer(1, 14))

        # Curl-Style HTTP Diagnostic Section in PDF
        curl_test_data = None
        for t in tests:
            t_name = t.get("test_name", "")
            metrics = t.get("metrics", {}) if isinstance(t.get("metrics"), dict) else {}
            data = t.get("data", {}) if isinstance(t.get("data"), dict) else {}
            if t_name == "Curl-Style HTTP Diagnostic" or "http_diagnostic" in metrics or "http_diagnostic" in data or "method" in data or "method" in metrics:
                curl_test_data = metrics.get("http_diagnostic") or data.get("http_diagnostic") or metrics or data
                break


        if curl_test_data and isinstance(curl_test_data, dict):
            story.append(Paragraph("Curl-Style HTTP Diagnostic", h2_style))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#38BDF8"), spaceAfter=10))

            req_u = str(curl_test_data.get("request_url", ""))
            fin_u = str(curl_test_data.get("final_url", ""))
            mth = str(curl_test_data.get("method", "GET"))
            st_c = str(curl_test_data.get("status_code", 0))
            rsn = str(curl_test_data.get("reason", ""))
            tm = curl_test_data.get("timing", {}) if isinstance(curl_test_data.get("timing"), dict) else {}

            dns_ms = f"{tm.get('dns_ms'):.1f} ms" if tm.get('dns_ms') is not None else "N/A"
            tcp_ms = f"{tm.get('tcp_ms'):.1f} ms" if tm.get('tcp_ms') is not None else "N/A"
            tls_ms = f"{tm.get('tls_ms'):.1f} ms" if tm.get('tls_ms') is not None else "N/A"
            ttfb_ms = f"{tm.get('ttfb_ms'):.1f} ms" if tm.get('ttfb_ms') is not None else "N/A"
            trf_ms = f"{tm.get('transfer_ms'):.1f} ms" if tm.get('transfer_ms') is not None else "N/A"
            tot_ms = f"{tm.get('total_ms', 0.0):.1f} ms"

            timing_table_data = [
                ["DNS Lookup", "TCP Connect", "TLS Handshake", "TTFB", "Transfer", "Total Duration"],
                [dns_ms, tcp_ms, tls_ms, ttfb_ms, trf_ms, tot_ms]
            ]
            t_tbl = Table(timing_table_data, colWidths=[90, 90, 90, 90, 90, 90])
            t_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER")
            ]))
            story.append(t_tbl)
            story.append(Spacer(1, 14))

        # Appendix: Monospaced Raw CLI Output Blocks
        story.append(PageBreak())
        story.append(Paragraph("Appendix: Detailed Raw Command Telemetry", h2_style))

        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CBD5E1"), spaceAfter=10))

        for t in tests:
            t_name = str(t.get("test_name", ""))
            t_raw = str(t.get("raw_output", ""))
            t_err = str(t.get("error_output", ""))
            t_cmd = str(t.get("command", "N/A"))

            raw_combined = t_raw
            if t_err:
                raw_combined += f"\n\n--- STDERR ---\n{t_err}"

            if not raw_combined.strip():
                raw_combined = "No raw CLI output captured for this module."

            # Truncate extremely long raw output if over 40 lines for PDF layout stability
            lines = raw_combined.splitlines()
            if len(lines) > 40:
                raw_combined = "\n".join(lines[:40]) + f"\n\n[... Truncated for PDF length ({len(lines) - 40} additional lines in HTML/JSON report) ...]"

            module_block = [
                Paragraph(f"<b>{t_name}</b> (Command: <code>{t_cmd}</code>)", body_style),
                Spacer(1, 4),
                Table([[Paragraph(raw_combined.replace("\n", "<br/>").replace(" ", "&nbsp;"), mono_style)]], colWidths=[540], style=[
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                    ("PADDING", (0, 0), (-1, -1), 6),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1"))
                ]),
                Spacer(1, 10)
            ]
            story.append(KeepTogether(module_block))

        doc.build(story, canvasmaker=NumberedCanvas)
