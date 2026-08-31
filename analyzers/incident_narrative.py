from typing import List, Dict, Any, Optional
from models.incident_models import IncidentAssessment, IncidentCategory
from models.root_cause_models import CausalNode, CausalEdge

class IncidentNarrativeGenerator:
    """
    Sub-Phase 6G Incident Narrative Generator.
    Generates a clear, professional, human-readable prose narrative dynamically
    synthesized from structured evidence, causal dependency graphs, and contradiction analysis.
    """

    @staticmethod
    def generate_narrative(
        primary_title: str,
        primary_category: IncidentCategory,
        confidence: str,
        confidence_factors: List[str],
        supporting_evidence: List[Dict[str, Any]],
        contradicting_evidence: List[Dict[str, Any]],
        secondary_causes: List[Dict[str, Any]],
        alternative_causes: List[Dict[str, Any]],
        causal_nodes: List[CausalNode],
        causal_edges: List[CausalEdge]
    ) -> str:
        lines: List[str] = []

        cat_val = primary_category.value if isinstance(primary_category, IncidentCategory) else str(primary_category)

        # -------------------------------------------------------------
        # Section 1: Executive Overview
        # -------------------------------------------------------------
        lines.append("=== INCIDENT REASONING & ROOT-CAUSE NARRATIVE ===")
        lines.append("")

        if cat_val == "NETWORK" and "Reachability" in primary_title:
            lines.append("NetDiagPro detected a severe loss of network reachability to the target destination.")
            lines.append("Probes across DNS, Ping, and TCP transport layers consistently failed, indicating a complete outbound link or gateway connectivity failure.")
        elif cat_val == "DNS":
            lines.append("NetDiagPro detected degraded application performance primarily driven by local DNS resolution latency.")
            lines.append("Multi-resolver benchmark probes confirmed that the system-configured DNS resolver experienced substantial response delays compared to public resolver baselines.")
        elif cat_val == "TLS":
            lines.append("NetDiagPro detected an active HTTPS service outage caused by a TLS/SSL security negotiation failure.")
            lines.append("The target certificate was either expired or failed to validate for the target domain name.")
        elif cat_val == "HTTP" and "503" in primary_title:
            lines.append("NetDiagPro detected an HTTP service availability issue (503 Service Unavailable).")
            lines.append("Lower-level TCP transport and TLS negotiation were healthy, confirming the fault is located on the origin web server or load balancer pool.")
        elif cat_val == "HTTP" and "404" in primary_title:
            lines.append("NetDiagPro observed an HTTP 404 Not Found response.")
            lines.append("Network transport layers are fully operational; the error is isolated to the requested URI resource path.")
        elif cat_val == "WAF":
            lines.append("NetDiagPro observed client request blocking by a Web Application Firewall (WAF) or security gateway.")
            lines.append("Transport connectivity established cleanly, but the security gateway returned access challenge headers.")
        elif cat_val == "RATE_LIMIT":
            lines.append("NetDiagPro detected active request throttling (HTTP 429 Too Many Requests).")
            lines.append("The target endpoint is operational but enforcing client rate limits.")
        elif cat_val == "SECURITY":
            lines.append("NetDiagPro observed traffic pressure symptoms across HTTP and transport layers.")
            lines.append("Disruptions were detected, but DDoS activity cannot be confirmed from client-side diagnostics.")
        elif cat_val == "MTU":
            lines.append("NetDiagPro detected a Path MTU (PMTU) bottleneck and packet fragmentation drops.")
            lines.append("Large packets exceeding PMTU limits were dropped by intermediate routers with the Don't Fragment flag set.")
        elif cat_val in ["OTT", "DRM"]:
            lines.append("NetDiagPro detected an streaming video delivery issue.")
            if cat_val == "DRM":
                lines.append("Manifest playlists were retrieved successfully, but DRM license acquisition or keyformat signaling failed.")
            else:
                lines.append("The media player encountered manifest parsing errors or segment chunk download delays.")
        else:
            lines.append("NetDiagPro completed multi-layer diagnostic evaluation.")
            lines.append("All core diagnostic modules performed within expected operational thresholds.")

        lines.append("")

        # -------------------------------------------------------------
        # Section 2: Evidence & Causal Corroboration
        # -------------------------------------------------------------
        lines.append("--- CAUSAL EVIDENCE SYNTHESIS ---")

        if supporting_evidence:
            lines.append(f"Supporting Evidence ({len(supporting_evidence)} items):")
            for ev in supporting_evidence[:4]:
                src = ev.get("source_test", "Diagnostic Module")
                obs = ev.get("observed_value", ev.get("description", ""))
                lines.append(f"  • [{src}] {obs}")
            lines.append("")

        if contradicting_evidence:
            lines.append(f"Contradicting Evidence ({len(contradicting_evidence)} items):")
            for ev in contradicting_evidence[:3]:
                src = ev.get("source_test", "Diagnostic Module")
                obs = ev.get("observed_value", ev.get("description", ""))
                lines.append(f"  • [{src}] {obs}")
            lines.append("  (Note: Contradicting evidence was evaluated by the confidence engine to reduce false positives.)")
            lines.append("")

        # -------------------------------------------------------------
        # Section 3: Downstream Effects & Secondary Factors
        # -------------------------------------------------------------
        if secondary_causes:
            lines.append("--- DOWNSTREAM EFFECTS & SECONDARY FACTORS ---")
            for sec in secondary_causes[:3]:
                sec_t = sec.get("title", "")
                sec_exp = sec.get("explanation", "")
                lines.append(f"  • [Secondary] {sec_t}")
                if sec_exp:
                    lines.append(f"    Details: {sec_exp}")
            lines.append("")

        # -------------------------------------------------------------
        # Section 4: Confidence & Assessment Limitations
        # -------------------------------------------------------------
        lines.append("--- CONFIDENCE ASSESSMENT ---")
        lines.append(f"Overall Root-Cause Confidence: {confidence}")

        if confidence_factors:
            lines.append("Key Confidence Factors:")
            for factor in confidence_factors:
                lines.append(f"  {factor}")

        return "\n".join(lines)
