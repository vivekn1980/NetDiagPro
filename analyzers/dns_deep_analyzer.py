from typing import Dict, Any, List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, Inference, ConfidenceLevel, Recommendation

class DNSDeepAnalyzer:
    """
    Sub-Phase 6E Deep DNS Correlated Analysis Engine.
    Processes Deep DNS Diagnostic metrics and generates evidence-based findings,
    inferences, health score adjustments, and actionable recommendations.
    """

    @staticmethod
    def analyze_dns_deep_metrics(metrics: Dict[str, Any]) -> Dict[str, Any]:
        findings: List[Finding] = []
        recommendations: List[Recommendation] = []
        observations: List[str] = []

        if not metrics or not isinstance(metrics, dict):
            return {"findings": [], "recommendations": [], "observations": [], "penalty": 0}

        penalty = 0
        consistency = metrics.get("consistency_status", "CONSISTENT")
        cname_chain = metrics.get("cname_chain", [])
        dnssec = metrics.get("dnssec_results", {})
        comparisons = metrics.get("resolver_comparisons", [])

        # 1. Resolver Inconsistency Analysis
        if consistency == "INCONSISTENT":
            penalty += 10
            findings.append(Finding(
                title="Inconsistent DNS Resolver Responses",
                severity=Severity.MEDIUM,
                category=RootCauseCategory.DNS_ISSUE,
                priority=RulePriority.MEDIUM,
                observations=[],
                inference=Inference(
                    statement="Tested public DNS resolvers returned differing IP addresses for target domain without evidence of CDN/GeoDNS backing.",
                    confidence=ConfidenceLevel.MEDIUM
                ),
                possible_causes=[
                    "DNS record propagation delay following recent zone update",
                    "Resolver-specific filtering or split-horizon DNS policies",
                    "Unannounced DNS load-balancing migration"
                ]
            ))
            recommendations.append(Recommendation(
                priority=Severity.MEDIUM,
                action="Verify DNS authoritative name server SOA serial numbers and propagation status.",
                reason="Different recursive resolvers are returning disparate IP answers.",
                evidence=f"Resolver consistency status: {consistency}"
            ))
        elif consistency == "MOSTLY_CONSISTENT":
            observations.append("DNS resolver answers differ across resolvers, consistent with CDN/GeoDNS geographic routing.")

        # 2. System Resolver Latency Profiling
        comp_a = next((c for c in comparisons if c.get("record_type") == "A"), None)
        if comp_a and isinstance(comp_a, dict):
            r_results = comp_a.get("resolver_results", [])
            sys_r = next((r for r in r_results if r.get("resolver_name") == "System"), None)
            pub_lats = [r.get("response_time_ms", 0.0) for r in r_results if r.get("resolver_name") != "System" and r.get("status") == "SUCCESS"]

            if sys_r and sys_r.get("status") == "SUCCESS" and pub_lats:
                sys_lat = sys_r.get("response_time_ms", 0.0)
                pub_avg = sum(pub_lats) / len(pub_lats)
                if sys_lat >= 150.0 and sys_lat >= (pub_avg * 2.5):
                    penalty += 8
                    findings.append(Finding(
                        title="Substantial System DNS Resolver Latency",
                        severity=Severity.MEDIUM,
                        category=RootCauseCategory.DNS_ISSUE,
                        priority=RulePriority.MEDIUM,
                        observations=[],
                        inference=Inference(
                            statement=f"System DNS resolver latency ({sys_lat:.0f} ms) is significantly higher than public DNS resolvers (Avg {pub_avg:.0f} ms).",
                            confidence=ConfidenceLevel.HIGH
                        ),
                        possible_causes=[
                            "Overloaded local router or upstream ISP recursive resolver",
                            "High network round-trip latency to configured local DNS server",
                            "DNS resolver cache misses or internal timeout retries"
                        ]
                    ))
                    recommendations.append(Recommendation(
                        priority=Severity.MEDIUM,
                        action="Consider configuring high-performance secondary DNS resolvers (e.g. 1.1.1.1 or 8.8.8.8) on local network adapter.",
                        reason=f"System resolver response time ({sys_lat:.0f} ms) exceeds public DNS latency by {sys_lat - pub_avg:.0f} ms.",
                        evidence=f"System DNS Latency: {sys_lat:.0f} ms vs Public Avg: {pub_avg:.0f} ms"
                    ))

        # 3. DNSSEC Evidence Reporting
        if dnssec and isinstance(dnssec, dict):
            status_sec = dnssec.get("status")
            if status_sec == "SIGNED_EVIDENCE":
                observations.append("DNSSEC validation not performed; DNSSEC-related records/flags were observed.")

        # 4. CNAME Chain Telemetry
        if cname_chain:
            observations.append(f"CNAME Delegation Chain ({len(cname_chain)} hop(s)): {' -> '.join(cname_chain)}")

        return {
            "findings": findings,
            "recommendations": recommendations,
            "observations": observations,
            "penalty": penalty
        }
