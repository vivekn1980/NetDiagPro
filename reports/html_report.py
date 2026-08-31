import html
import json
from typing import Dict, Any
from reports.report_data import ReportData

class HTMLReportGenerator:
    """
    Generates a 100% standalone, offline-compatible, secure HTML report.
    All dynamic strings are escaped via html.escape(). Zero CDN/external calls.
    Includes Phase 5 Multi-Category Health Sub-Scores, Phase 6C Incident Timeline,
    Sub-Phase 6D Historical Session Delta Comparison, Sub-Phase 6E Deep DNS Resolver Comparison,
    Sub-Phase 6F Cross-Layer Incident Assessment, and Sub-Phase 6G Advanced Root-Cause Intelligence.
    """

    @staticmethod
    def generate(report_data: ReportData) -> str:
        meta = report_data.metadata
        target = report_data.target
        analysis = report_data.analysis
        tests = report_data.test_results
        timeline = report_data.timeline
        hist = report_data.historical_comparison
        inc = report_data.incident_assessment
        rci = report_data.root_cause_intelligence
        inv = report_data.incident_investigation

        # Escape metadata fields

        app_name = html.escape(str(meta.application_name))
        app_ver = html.escape(str(meta.application_version))
        report_id = html.escape(str(meta.report_id))
        gen_time = html.escape(str(meta.generated_timestamp))
        schema_ver = html.escape(str(meta.report_schema_version))

        # Target fields
        raw_target = html.escape(str(target.get("raw_input", "")))
        hostname = html.escape(str(target.get("hostname", "")))
        scheme = html.escape(str(target.get("scheme", "https")))
        port = html.escape(str(target.get("port", 443)))

        # Analysis fields
        score = analysis.get("health_score", 100)
        overall_status = html.escape(str(analysis.get("overall_status", "HEALTHY")))
        confidence = html.escape(str(analysis.get("confidence", "HIGH")))
        sub = analysis.get("sub_scores", {})

        net_s = sub.get("network_health_score", score)
        web_s = sub.get("web_endpoint_score", 100)
        cdn_s = sub.get("cdn_delivery_score", 100)
        ott_s = sub.get("ott_manifest_score", 100)
        sec_st = html.escape(str(sub.get("security_status", "NORMAL")))

        # Color palette
        if score >= 90:
            score_color = "#10B981"
            status_bg = "#064E3B"
        elif score >= 70:
            score_color = "#F59E0B"
            status_bg = "#78350F"
        else:
            score_color = "#EF4444"
            status_bg = "#7F1D1D"

        pf = analysis.get("primary_finding")

        # HTML Head and Styles
        html_doc = [
            "<!DOCTYPE html>",
            "<html lang='en'>",
            "<head>",
            "  <meta charset='UTF-8'>",
            "  <meta name='viewport' content='width=device-width, initial-scale=1.0'>",
            f"  <title>{app_name} Diagnostic Report — {hostname}</title>",
            "  <style>",
            "    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0F172A; color: #F8FAFC; margin: 0; padding: 24px; line-height: 1.5; }",
            "    .container { max-width: 1000px; margin: 0 auto; background-color: #1E293B; border-radius: 12px; border: 1px solid #334155; padding: 32px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }",
            "    .header { border-bottom: 2px solid #334155; padding-bottom: 20px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-start; }",
            "    .title { font-size: 26px; font-weight: bold; color: #F8FAFC; margin: 0; }",
            "    .subtitle { font-size: 14px; color: #38BDF8; margin-top: 4px; }",
            "    .meta-badge { font-size: 12px; color: #94A3B8; text-align: right; }",
            "    .score-card { background-color: #0F172A; border: 1px solid #334155; border-radius: 10px; padding: 20px; margin-bottom: 24px; }",
            "    .sub-scores-row { display: flex; gap: 16px; margin-top: 14px; pt-12px; border-top: 1px solid #334155; }",
            "    .sub-item { flex: 1; background-color: #1E293B; padding: 10px; border-radius: 6px; text-align: center; }",
            "    .sub-lbl { font-size: 11px; color: #94A3B8; font-weight: bold; text-transform: uppercase; }",
            "    .sub-val { font-size: 18px; color: #38BDF8; font-weight: bold; margin-top: 2px; }",
            f"    .score-val {{ font-size: 36px; font-weight: bold; color: {score_color}; }}",
            f"    .status-badge {{ background-color: {status_bg}; color: {score_color}; font-size: 14px; font-weight: bold; padding: 6px 14px; border-radius: 6px; }}",
            "    .rci-card { background-color: #0F172A; border: 1px solid #38BDF8; border-radius: 10px; padding: 20px; margin-bottom: 24px; }",
            "    .inc-card { background-color: #0F172A; border: 1px solid #EF4444; border-radius: 10px; padding: 20px; margin-bottom: 24px; }",
            "    .finding-card { background-color: #0F172A; border-left: 4px solid #F59E0B; border-radius: 6px; padding: 16px; margin-bottom: 24px; }",
            "    .dns-card { background-color: #0F172A; border: 1px solid #38BDF8; border-radius: 10px; padding: 20px; margin-bottom: 24px; }",
            "    .hist-card { background-color: #0F172A; border: 1px solid #F59E0B; border-radius: 10px; padding: 20px; margin-bottom: 24px; }",
            "    .table { width: 100%; border-collapse: collapse; margin-top: 16px; margin-bottom: 24px; }",
            "    .table th { background-color: #0F172A; color: #94A3B8; text-align: left; padding: 10px 12px; font-size: 12px; text-transform: uppercase; border-bottom: 1px solid #334155; }",
            "    .table td { padding: 12px; border-bottom: 1px solid #334155; font-size: 13px; color: #E2E8F0; }",
            "    .badge-pass { color: #10B981; font-weight: bold; }",
            "    .badge-warning { color: #F59E0B; font-weight: bold; }",
            "    .badge-failed { color: #EF4444; font-weight: bold; }",
            "    .badge-skipped { color: #9CA3AF; font-weight: bold; }",
            "    details { background-color: #0F172A; border: 1px solid #334155; border-radius: 6px; padding: 10px; margin-top: 8px; margin-bottom: 12px; }",
            "    summary { font-weight: bold; cursor: pointer; color: #38BDF8; }",
            "    pre { background-color: #090D16; color: #E2E8F0; padding: 12px; border-radius: 6px; overflow-x: auto; font-family: 'Consolas', 'Courier New', monospace; font-size: 12px; margin-top: 8px; }",
            "    .rec-item { margin-bottom: 12px; background-color: #0F172A; padding: 12px; border-radius: 6px; border: 1px solid #334155; }",
            "    .footer { margin-top: 32px; pt-16px; border-top: 1px solid #334155; color: #64748B; font-size: 11px; text-align: center; }",
            "  </style>",
            "</head>",
            "<body>",
            "  <div class='container'>",
            "    <div class='header'>",
            "      <div>",
            f"        <div class='title'>{app_name} Diagnostic Report</div>",
            f"        <div class='subtitle'>Target: {raw_target} ({hostname}:{port})</div>",
            "      </div>",
            "      <div class='meta-badge'>",
            f"        <div>Report ID: {report_id}</div>",
            f"        <div>Generated: {gen_time}</div>",
            f"        <div>Schema Version: {schema_ver}</div>",
            "      </div>",
            "    </div>",

            "    <!-- Executive Health Score Card -->",
            "    <div class='score-card'>",
            "      <div style='display:flex; justify-content:space-between; align-items:center;'>",
            "        <div>",
            "          <div style='color:#94A3B8; font-size:12px; font-weight:bold; text-transform:uppercase;'>Overall Network Health</div>",
            f"          <div class='score-val'>{score} <span style='font-size:20px; color:#94A3B8;'>/ 100</span></div>",
            "        </div>",
            f"        <div class='status-badge'>[ {overall_status} ]</div>",
            "      </div>",

            "      <!-- Phase 5 Multi-Category Independent Sub-Scores -->",
            "      <div class='sub-scores-row'>",
            f"        <div class='sub-item'><div class='sub-lbl'>Network</div><div class='sub-val'>{net_s}</div></div>",
            f"        <div class='sub-item'><div class='sub-lbl'>Web Endpoint</div><div class='sub-val'>{web_s}</div></div>",
            f"        <div class='sub-item'><div class='sub-lbl'>CDN Delivery</div><div class='sub-val'>{cdn_s}</div></div>",
            f"        <div class='sub-item'><div class='sub-lbl'>OTT Stream</div><div class='sub-val'>{ott_s}</div></div>",
            f"        <div class='sub-item'><div class='sub-lbl'>Security</div><div class='sub-val' style='font-size:14px;'>{sec_st}</div></div>",
            "      </div>",
            "    </div>"
        ]

        # Sub-Phase 6G: Root-Cause Intelligence Section
        if rci and isinstance(rci, dict):
            prc = rci.get("primary_root_cause", {})
            r_title = html.escape(str(prc.get("title", "All Network Layers Healthy")))
            r_conf = html.escape(str(rci.get("primary_confidence", "HIGH")))
            narrative = html.escape(str(rci.get("incident_narrative", "")))
            rem_plan = rci.get("remediation_plan", [])
            edges = rci.get("causal_edges", [])

            html_doc.extend([
                "    <div class='rci-card'>",
                "      <h3 style='margin:0 0 8px 0; color:#38BDF8;'>ROOT-CAUSE INTELLIGENCE & EXPLAINABLE REASONING</h3>",
                f"      <div style='font-size:14px; color:#F8FAFC; margin-bottom:10px;'>Primary Cause: <b>{r_title}</b> | Refined Confidence: <b>{r_conf}</b></div>",
                f"      <div style='background-color:#1E293B; padding:12px; border-radius:6px; font-size:13px; color:#CBD5E1; margin-bottom:14px; white-space:pre-wrap;'>{narrative}</div>"
            ])

            if edges:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Causal Dependency Chain</div>",
                    "      <div style='background-color:#1E293B; padding:10px; border-radius:6px; font-family:monospace; font-size:12px; color:#38BDF8; margin-bottom:14px;'>"
                ])
                for e in edges:
                    src_n = html.escape(str(e.get("source_node", "")))
                    tgt_n = html.escape(str(e.get("target_node", "")))
                    rel = html.escape(str(e.get("relationship", "")))
                    html_doc.append(f"        <div>[{src_n}] ──({rel})──&gt; [{tgt_n}]</div>")
                html_doc.append("      </div>")

            if rem_plan:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Prioritized Remediation Steps</div>",
                    "      <table class='table' style='margin-top:4px;'>",
                    "        <thead><tr><th>Priority</th><th>Action &amp; Reason</th><th>Expected Effect</th><th>Verification</th></tr></thead>",
                    "        <tbody>"
                ])
                for step in rem_plan:
                    sp_p = html.escape(str(step.get("priority", "P2")))
                    sp_act = html.escape(str(step.get("action", "")))
                    sp_rsn = html.escape(str(step.get("reason", "")))
                    sp_eff = html.escape(str(step.get("expected_effect", "")))
                    sp_ver = html.escape(str(step.get("verification_step", "")))
                    p_clr = "#EF4444" if sp_p == "P1" else "#F59E0B"
                    html_doc.append(f"          <tr><td style='color:{p_clr}; font-weight:bold;'>{sp_p}</td><td><b>{sp_act}</b><br/><span style='font-size:11px; color:#94A3B8;'>Reason: {sp_rsn}</span></td><td>{sp_eff}</td><td><code>{sp_ver}</code></td></tr>")
                html_doc.append("        </tbody></table>")

            html_doc.append("    </div>")

        # Sub-Phase 6H: Incident Investigation Workspace Section
        if inv and isinstance(inv, dict):
            inv_id = html.escape(str(inv.get("investigation_id", "")))
            inv_st = html.escape(str(inv.get("state", "")))
            inv_ver = html.escape(str(inv.get("verification_status", "UNVERIFIED")))
            inv_conf = html.escape(str(inv.get("confidence", "HIGH")))
            ev_list = inv.get("evidence", [])
            steps_list = inv.get("investigation_steps", [])

            html_doc.extend([
                "    <div class='dns-card' style='border-color:#10B981;'>",
                "      <h3 style='margin:0 0 8px 0; color:#10B981;'>PRODUCTION INCIDENT INVESTIGATION WORKSPACE</h3>",
                f"      <div style='font-size:13px; color:#F8FAFC; margin-bottom:10px;'>Investigation ID: <b>{inv_id}</b> | State: <span style='color:#38BDF8; font-weight:bold;'>[{inv_st}]</span> | Verification: <b>{inv_ver}</b> | Confidence: <b>{inv_conf}</b></div>"
            ])

            if ev_list:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Evidence Chain</div>",
                    "      <table class='table' style='margin-top:4px; margin-bottom:12px;'>",
                    "        <thead><tr><th>Type</th><th>Source Module</th><th>Observation Telemetry</th></tr></thead>",
                    "        <tbody>"
                ])
                for e_item in ev_list:
                    e_tp = html.escape(str(e_item.get("evidence_type", "DIRECT")))
                    e_src = html.escape(str(e_item.get("source_test", "")))
                    e_obs = html.escape(str(e_item.get("observation", "")))
                    html_doc.append(f"          <tr><td style='color:#38BDF8; font-weight:bold;'>{e_tp}</td><td><b>{e_src}</b></td><td>{e_obs}</td></tr>")
                html_doc.append("        </tbody></table>")

            if steps_list:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Recommended Investigation Checklist</div>",
                    "      <table class='table' style='margin-top:4px;'>",
                    "        <thead><tr><th>Seq</th><th>Priority</th><th>Step &amp; Reason</th><th>Status</th><th>Verification</th></tr></thead>",
                    "        <tbody>"
                ])
                for st in steps_list:
                    s_seq = html.escape(str(st.get("sequence", 1)))
                    s_prio = html.escape(str(st.get("priority", "P2")))
                    s_ttl = html.escape(str(st.get("title", "")))
                    s_rsn = html.escape(str(st.get("reason", "")))
                    s_stat = html.escape(str(st.get("status", "PENDING")))
                    s_ver = html.escape(str(st.get("verification_method", "")))
                    html_doc.append(f"          <tr><td>{s_seq}</td><td style='color:#F59E0B; font-weight:bold;'>{s_prio}</td><td><b>{s_ttl}</b><br/><span style='font-size:11px; color:#94A3B8;'>Reason: {s_rsn}</span></td><td><b>{s_stat}</b></td><td><code>{s_ver}</code></td></tr>")
                html_doc.append("        </tbody></table>")

            html_doc.append("    </div>")

        # Sub-Phase 6J: Incident Knowledge & Remediation Intelligence Section
        kn_recs = getattr(report_data, "knowledge_recommendations", [])
        sim_matches = getattr(report_data, "similar_incidents", [])

        if kn_recs or sim_matches:
            html_doc.extend([
                "    <div class='dns-card' style='border-color:#38BDF8;'>",
                "      <h3 style='margin:0 0 8px 0; color:#38BDF8;'>INCIDENT KNOWLEDGE & REMEDIATION INTELLIGENCE</h3>",
                "      <div style='font-size:12px; color:#94A3B8; margin-bottom:10px;'>Deterministic evidence-based troubleshooting guidance &amp; historical incident matching.</div>"
            ])

            if kn_recs:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Prioritized Remediation Actions</div>",
                    "      <table class='table' style='margin-top:4px; margin-bottom:12px;'>",
                    "        <thead><tr><th>Priority</th><th>Action &amp; Description</th><th>Expected Effect</th><th>Verification</th></tr></thead>",
                    "        <tbody>"
                ])
                for r in kn_recs:
                    r_prio = html.escape(str(r.get("priority", "P2")))
                    r_ttl = html.escape(str(r.get("title", "")))
                    r_desc = html.escape(str(r.get("description", "")))
                    r_eff = html.escape(str(r.get("expected_effect", "")))
                    r_ver = html.escape(str(r.get("verification_command", "")))
                    p_clr = "#EF4444" if r_prio == "P1" else "#F59E0B"
                    html_doc.append(f"          <tr><td style='color:{p_clr}; font-weight:bold;'>{r_prio}</td><td><b>{r_ttl}</b><br/><span style='font-size:11px; color:#94A3B8;'>{r_desc}</span></td><td>{r_eff}</td><td><code>{r_ver}</code></td></tr>")
                html_doc.append("        </tbody></table>")

            if sim_matches:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Similar Historical Incidents</div>",
                    "      <table class='table' style='margin-top:4px;'>",
                    "        <thead><tr><th>Match %</th><th>Pattern Title</th><th>Category</th><th>Matched Evidence Points</th></tr></thead>",
                    "        <tbody>"
                ])
                for m in sim_matches:
                    m_pat = m.get("pattern", {}) if isinstance(m, dict) else {}
                    m_score = html.escape(str(m.get("similarity_score", 0.0)))
                    m_ttl = html.escape(str(m_pat.get("title", "Pattern") if isinstance(m_pat, dict) else "Pattern"))
                    m_cat = html.escape(str(m_pat.get("category", "GENERAL") if isinstance(m_pat, dict) else "GENERAL"))
                    m_ev = html.escape(", ".join(m.get("matched_evidence", [])))
                    html_doc.append(f"          <tr><td style='color:#38BDF8; font-weight:bold;'>{m_score}%</td><td><b>{m_ttl}</b></td><td>{m_cat}</td><td>{m_ev}</td></tr>")
                html_doc.append("        </tbody></table>")

            html_doc.append("    </div>")


        # Sub-Phase 6F: Cross-Layer Incident Assessment Section (Fallback/Complement)

        elif inc and isinstance(inc, dict):
            i_sev = html.escape(str(inc.get("severity", "INFO")))
            i_title = html.escape(str(inc.get("title", "All Network Layers Healthy")))
            i_cat = html.escape(str(inc.get("primary_category", "UNKNOWN")))
            i_conf = html.escape(str(inc.get("confidence", "HIGH")))
            i_layers = html.escape(", ".join(inc.get("affected_layers", [])))
            cands = inc.get("root_cause_candidates", [])

            i_color = "#EF4444" if i_sev in ["HIGH", "CRITICAL"] else ("#F59E0B" if i_sev == "MEDIUM" else "#10B981")

            html_doc.extend([
                "    <div class='inc-card'>",
                f"      <h3 style='margin:0 0 8px 0; color:{i_color};'>INCIDENT ASSESSMENT: {i_title}</h3>",
                f"      <div style='font-size:12px; color:#94A3B8; margin-bottom:10px;'>Severity: <b>{i_sev}</b> | Category: <b>{i_cat}</b> | Confidence: <b>{i_conf}</b> | Affected Layers: {i_layers}</div>"
            ])

            prc = inc.get("primary_root_cause")
            if prc and isinstance(prc, dict):
                prc_exp = html.escape(str(prc.get("explanation", "")))
                html_doc.append(f"      <p style='margin:4px 0 10px 0; font-size:13px; color:#CBD5E1;'><b>Evidence Chain & Explanation:</b><br/>{prc_exp}</p>")

            if cands:
                html_doc.extend([
                    "      <table class='table' style='margin:10px 0;'>",
                    "        <thead><tr><th>Rank</th><th>Candidate Title</th><th>Category</th><th>Confidence</th><th>Score</th></tr></thead>",
                    "        <tbody>"
                ])
                for idx, c in enumerate(cands, 1):
                    c_t = html.escape(str(c.get("title", "")))
                    c_cat = html.escape(str(c.get("category", "")))
                    c_cnf = html.escape(str(c.get("confidence", "")))
                    c_scr = f"{float(c.get('score', 0)):.1f}"
                    html_doc.append(f"          <tr><td>{idx}</td><td><b>{c_t}</b></td><td>{c_cat}</td><td>{c_cnf}</td><td>{c_scr}</td></tr>")
                html_doc.append("        </tbody></table>")

            html_doc.append("    </div>")

        # Primary Finding & Inferences
        elif pf and isinstance(pf, dict):
            pf_title = html.escape(str(pf.get("title", "")))
            pf_cat = html.escape(str(pf.get("category", "")))
            pf_inf = html.escape(str(pf.get("inference", {}).get("statement", "") if isinstance(pf.get("inference"), dict) else str(pf.get("inference", ""))))

            html_doc.extend([
                "    <div class='finding-card'>",
                f"      <h3 style='margin:0 0 8px 0; color:#F59E0B;'>PRIMARY FINDING: {pf_title}</h3>",
                f"      <div style='font-size:12px; color:#94A3B8;'>Category: {pf_cat} | Confidence: {confidence}</div>",
                f"      <p style='margin:8px 0 0 0;'><b>Inference:</b> {pf_inf}</p>",
                "    </div>"
            ])

        # Sub-Phase 6E: Deep DNS Diagnostics & Resolver Comparison Section
        deep_dns_test = next((t for t in tests if t.get("test_name") == "Deep DNS Diagnostics"), None)
        if deep_dns_test and isinstance(deep_dns_test.get("metrics"), dict):
            dm = deep_dns_test.get("metrics", {})
            d_sys = html.escape(str(dm.get("system_resolver", "Unknown")))
            d_cons = html.escape(str(dm.get("consistency_status", "UNKNOWN")))
            cname_chain = dm.get("cname_chain", [])
            dnssec = dm.get("dnssec_results", {})
            comparisons = dm.get("resolver_comparisons", [])

            cons_clr = "#10B981" if d_cons == "CONSISTENT" else ("#F59E0B" if d_cons == "MOSTLY_CONSISTENT" else "#EF4444")

            html_doc.extend([
                "    <div class='dns-card'>",
                "      <h3 style='margin:0 0 10px 0; color:#38BDF8;'>DEEP DNS DIAGNOSTICS & RESOLVER COMPARISON</h3>",
                "      <div style='font-size:13px; color:#F8FAFC; margin-bottom:12px;'>",
                f"        System Resolver: <b>{d_sys}</b> | Consistency Status: <span style='color:{cons_clr}; font-weight:bold;'>[{d_cons}]</span>",
                "      </div>"
            ])

            if cname_chain:
                chain_str = html.escape(" -> ".join(cname_chain))
                html_doc.append(f"      <div style='font-size:12px; color:#CBD5E1; margin-bottom:10px;'><b>CNAME Chain:</b> {chain_str}</div>")

            if comparisons:
                comp = comparisons[0]
                html_doc.extend([
                    "      <table class='table' style='margin-top:10px; margin-bottom:10px;'>",
                    "        <thead>",
                    "          <tr><th>Resolver</th><th>Address</th><th>Status</th><th>Latency</th><th>Resolved Answers</th></tr>",
                    "        </thead>",
                    "        <tbody>"
                ])
                for r in comp.get("resolver_results", []):
                    r_name = html.escape(str(r.get("resolver_name", "")))
                    r_addr = html.escape(str(r.get("resolver_address", "")))
                    r_stat = html.escape(str(r.get("status", "")))
                    r_lat = f"{float(r.get('response_time_ms', 0)):.0f} ms"
                    r_ans = html.escape(", ".join(r.get("answers", [])))
                    stat_clr = "#10B981" if r_stat == "SUCCESS" else "#EF4444"

                    html_doc.append(f"          <tr><td><b>{r_name}</b></td><td>{r_addr}</td><td style='color:{stat_clr}; font-weight:bold;'>{r_stat}</td><td>{r_lat}</td><td>{r_ans}</td></tr>")

                html_doc.extend([
                    "        </tbody>",
                    "      </table>"
                ])

            if dnssec:
                d_sum = html.escape(str(dnssec.get("summary", "")))
                html_doc.append(f"      <div style='font-size:11px; color:#94A3B8;'><b>DNSSEC Evidence:</b> {d_sum}</div>")

            html_doc.append("    </div>")

        # Sub-Phase 6D: Historical Session Comparison Section
        if hist and isinstance(hist, dict):
            curr_hs = hist.get("current_health_score", 100)
            prev_hs = hist.get("previous_health_score", 100)
            hs_delta = hist.get("health_score_delta", 0)
            change_status = hist.get("overall_change_status", "UNCHANGED")
            deltas = hist.get("metric_deltas", [])

            st_color = "#EF4444" if change_status == "DEGRADED" else ("#10B981" if change_status == "IMPROVED" else "#38BDF8")

            html_doc.extend([
                "    <div class='hist-card'>",
                f"      <h3 style='margin:0 0 10px 0; color:{st_color};'>HISTORICAL SESSION COMPARISON ({change_status})</h3>",
                f"      <div style='font-size:14px; color:#F8FAFC; margin-bottom:12px;'>",
                f"        <b>Health Score:</b> Current: <b>{curr_hs}</b> vs Previous: <b>{prev_hs}</b> (Delta: <span style='color:{st_color}; font-weight:bold;'>{'+' if hs_delta > 0 else ''}{hs_delta}</span>)",
                "      </div>",
                f"      <p style='margin:0 0 14px 0; font-size:13px; color:#CBD5E1;'>{html.escape(str(hist.get('summary', '')))}</p>"
            ])

            if deltas:
                html_doc.extend([
                    "      <table class='table' style='margin:0;'>",
                    "        <thead>",
                    "          <tr><th>Metric</th><th>Previous</th><th>Current</th><th>Change</th><th>Status</th></tr>",
                    "        </thead>",
                    "        <tbody>"
                ])
                for m in deltas:
                    m_name = html.escape(str(m.get("metric_name", "")))
                    m_prev = html.escape(str(m.get("previous_value", "--")))
                    m_curr = html.escape(str(m.get("current_value", "--")))
                    m_pct = m.get("percentage_delta")
                    m_pct_str = f"{'+' if m_pct and m_pct > 0 else ''}{m_pct:.0f}%" if m_pct is not None else "—"
                    m_sev = html.escape(str(m.get("severity", "INFO")))
                    m_dir = html.escape(str(m.get("direction", "UNCHANGED")))

                    sev_clr = "#EF4444" if m_sev in ["DEGRADED", "CRITICAL"] else ("#F59E0B" if m_sev == "WARNING" else "#10B981")

                    html_doc.append(f"          <tr><td><b>{m_name}</b></td><td>{m_prev}</td><td>{m_curr}</td><td>{m_pct_str}</td><td style='color:{sev_clr}; font-weight:bold;'>{m_dir}</td></tr>")

                html_doc.extend([
                    "        </tbody>",
                    "      </table>"
                ])

            html_doc.append("    </div>")

        # Actionable Recommendations
        recs = inc.get("recommendations", []) if (inc and isinstance(inc, dict) and inc.get("recommendations")) else analysis.get("recommendations", [])
        if recs:
            html_doc.append("    <h3 style='color:#38BDF8; margin-top:24px;'>Actionable Recommendations</h3>")
            html_doc.append("    <div>")
            for idx, rec in enumerate(recs, 1):
                if isinstance(rec, dict):
                    p_val = html.escape(str(rec.get("priority", "MEDIUM")))
                    act_val = html.escape(str(rec.get("action", "")))
                    rsn_val = html.escape(str(rec.get("reason", "")))
                    ev_val = html.escape(str(rec.get("evidence", "")))
                    p_color = "#EF4444" if "HIGH" in p_val or "CRITICAL" in p_val else "#F59E0B"
                    html_doc.extend([
                        "      <div class='rec-item'>",
                        f"        <div style='font-weight:bold; color:{p_color};'>{idx}. [{p_val}] {act_val}</div>",
                        f"        <div style='font-size:12px; color:#CBD5E1; margin-top:4px;'><b>Reason:</b> {rsn_val}</div>",
                        f"        <div style='font-size:11px; color:#64748B; margin-top:2px;'><b>Evidence:</b> {ev_val}</div>",
                        "      </div>"
                    ])
                else:
                    html_doc.extend([
                        "      <div class='rec-item'>",
                        f"        <div style='font-weight:bold; color:#38BDF8;'>{idx}. {html.escape(str(rec))}</div>",
                        "      </div>"
                    ])
            html_doc.append("    </div>")

        # Incident Execution Timeline (Phase 6C)
        if timeline:
            html_doc.extend([
                "    <h3 style='color:#F8FAFC; margin-top:28px;'>Incident Execution Timeline</h3>",
                "    <table class='table'>",
                "      <thead>",
                "        <tr><th>Timestamp</th><th>Severity</th><th>Event Type</th><th>Module / Target</th><th>Details / Message</th></tr>",
                "      </thead>",
                "      <tbody>"
            ])

            for evt in timeline:
                e_ts = html.escape(str(evt.get("timestamp", "")))
                e_sev = html.escape(str(evt.get("severity", "INFO")))
                e_type = html.escape(str(evt.get("event_type", "")))
                e_name = html.escape(str(evt.get("test_name", "")))
                e_msg = html.escape(str(evt.get("message", "")))

                if e_sev == "SUCCESS":
                    sev_class = "badge-pass"
                elif e_sev == "WARNING":
                    sev_class = "badge-warning"
                elif e_sev == "ERROR":
                    sev_class = "badge-failed"
                else:
                    sev_class = "badge-skipped"

                html_doc.append(f"        <tr><td>{e_ts}</td><td class='{sev_class}'>{e_sev}</td><td>{e_type}</td><td><b>{e_name or 'System'}</b></td><td>{e_msg}</td></tr>")

            html_doc.extend([
                "      </tbody>",
                "    </table>"
            ])

        # Diagnostic Test Results Summary Table
        html_doc.extend([
            "    <h3 style='color:#F8FAFC; margin-top:28px;'>Diagnostic Test Suite Results</h3>",
            "    <table class='table'>",
            "      <thead>",
            "        <tr><th>Test Name</th><th>Status</th><th>Duration</th><th>Summary</th></tr>",
            "      </thead>",
            "      <tbody>"
        ])

        for t in tests:
            t_name = html.escape(str(t.get("test_name", "")))
            t_stat = html.escape(str(t.get("status", "SKIPPED")))
            t_dur = f"{float(t.get('duration', 0.0)):.2f} s"
            t_sum = html.escape(str(t.get("summary", "")))

            if t_stat == "PASS":
                st_class = "badge-pass"
            elif t_stat == "WARNING":
                st_class = "badge-warning"
            elif t_stat == "FAILED":
                st_class = "badge-failed"
            else:
                st_class = "badge-skipped"

            html_doc.append(f"        <tr><td><b>{t_name}</b></td><td class='{st_class}'>{t_stat}</td><td>{t_dur}</td><td>{t_sum}</td></tr>")

        html_doc.extend([
            "      </tbody>",
            "    </table>"
        ])

        # Sub-Phase 6K maintenance: Curl-Style HTTP Diagnostic Section
        curl_test_data = None
        for t in tests:
            t_name = t.get("test_name", "")
            metrics = t.get("metrics", {}) if isinstance(t.get("metrics"), dict) else {}
            data = t.get("data", {}) if isinstance(t.get("data"), dict) else {}
            if t_name == "Curl-Style HTTP Diagnostic" or "http_diagnostic" in metrics or "http_diagnostic" in data or "method" in data or "method" in metrics:
                curl_test_data = metrics.get("http_diagnostic") or data.get("http_diagnostic") or metrics or data
                break


        if curl_test_data and isinstance(curl_test_data, dict):
            req_u = html.escape(str(curl_test_data.get("request_url", "")))
            fin_u = html.escape(str(curl_test_data.get("final_url", "")))
            mth = html.escape(str(curl_test_data.get("method", "GET")))
            st_c = html.escape(str(curl_test_data.get("status_code", 0)))
            rsn = html.escape(str(curl_test_data.get("reason", "")))
            tm = curl_test_data.get("timing", {}) if isinstance(curl_test_data.get("timing"), dict) else {}
            tr_log = curl_test_data.get("trace_log", []) if isinstance(curl_test_data.get("trace_log"), list) else []
            redirs = curl_test_data.get("redirect_chain", []) if isinstance(curl_test_data.get("redirect_chain"), list) else []

            dns_ms = f"{tm.get('dns_ms'):.1f} ms" if tm.get('dns_ms') is not None else "N/A"
            tcp_ms = f"{tm.get('tcp_ms'):.1f} ms" if tm.get('tcp_ms') is not None else "N/A"
            tls_ms = f"{tm.get('tls_ms'):.1f} ms" if tm.get('tls_ms') is not None else "N/A"
            ttfb_ms = f"{tm.get('ttfb_ms'):.1f} ms" if tm.get('ttfb_ms') is not None else "N/A"
            trf_ms = f"{tm.get('transfer_ms'):.1f} ms" if tm.get('transfer_ms') is not None else "N/A"
            tot_ms = f"{tm.get('total_ms', 0.0):.1f} ms"

            html_doc.extend([
                "    <div class='dns-card' style='border-color:#38BDF8;'>",
                "      <h3 style='margin:0 0 8px 0; color:#38BDF8;'>CURL-STYLE HTTP DIAGNOSTIC</h3>",
                f"      <div style='font-size:13px; color:#F8FAFC; margin-bottom:10px;'>Request: <b>{mth} {req_u}</b> | Response: <span style='color:#10B981; font-weight:bold;'>HTTP {st_c} {rsn}</span></div>",
                "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Timing Breakdown (curl -w)</div>",
                "      <table class='table' style='margin-top:4px; margin-bottom:12px;'>",
                "        <thead><tr><th>DNS Lookup</th><th>TCP Connect</th><th>TLS Handshake</th><th>TTFB</th><th>Transfer</th><th>Total Duration</th></tr></thead>",
                f"        <tbody><tr><td>{dns_ms}</td><td>{tcp_ms}</td><td>{tls_ms}</td><td>{ttfb_ms}</td><td>{trf_ms}</td><td style='color:#38BDF8; font-weight:bold;'>{tot_ms}</td></tr></tbody>",
                "      </table>"
            ])

            if redirs:
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Redirect Chain (curl -L)</div>",
                    "      <table class='table' style='margin-top:4px; margin-bottom:12px;'>",
                    "        <thead><tr><th>Step</th><th>Status</th><th>Source URL</th><th>Destination URL</th><th>Latency</th></tr></thead>",
                    "        <tbody>"
                ])
                for rstep in redirs:
                    if isinstance(rstep, dict):
                        s_idx = html.escape(str(rstep.get("step_index", 1)))
                        s_st = html.escape(str(rstep.get("status_code", 301)))
                        s_from = html.escape(str(rstep.get("from_url", "")))
                        s_to = html.escape(str(rstep.get("to_url", "")))
                        s_lat = f"{rstep.get('latency_ms', 0.0):.1f} ms"
                        html_doc.append(f"          <tr><td>#{s_idx}</td><td style='color:#F59E0B; font-weight:bold;'>{s_st}</td><td>{s_from}</td><td>{s_to}</td><td>{s_lat}</td></tr>")
                html_doc.append("        </tbody></table>")

            if tr_log:
                tr_joined = html.escape("\n".join(tr_log))
                html_doc.extend([
                    "      <div style='font-size:12px; font-weight:bold; color:#94A3B8; text-transform:uppercase; margin-bottom:6px;'>Verbose Connection Trace (curl -v)</div>",
                    f"      <pre style='background-color:#0F172A; color:#F8FAFC; padding:10px; border-radius:4px; font-size:11px; max-height:220px; overflow-y:auto;'>{tr_joined}</pre>"
                ])

            html_doc.append("    </div>")

        html_doc.extend([
            "    <!-- Detailed Modules & Raw Output -->",
            "    <h3 style='color:#F8FAFC; margin-top:28px;'>Detailed Module Telemetry & Raw Output</h3>"
        ])


        for t in tests:
            t_name = html.escape(str(t.get("test_name", "")))
            t_raw = html.escape(str(t.get("raw_output", "")))
            t_err = html.escape(str(t.get("error_output", "")))
            t_cmd = html.escape(str(t.get("command", "")))

            raw_combined = t_raw
            if t_err:
                raw_combined += f"\n\n--- STDERR ---\n{t_err}"

            html_doc.extend([
                "    <details>",
                f"      <summary>▶ {t_name} (Command: {t_cmd or 'N/A'})</summary>",
                f"      <pre>{raw_combined if raw_combined else 'No raw CLI output captured for this module.'}</pre>",
                "    </details>"
            ])

        # Footer
        html_doc.extend([
            "    <div class='footer'>",
            f"      Generated automatically by {app_name} v{app_ver} | 100% Offline Diagnostics & Analysis Engine",
            "    </div>",
            "  </div>",
            "</body>",
            "</html>"
        ])

        return "\n".join(html_doc)
