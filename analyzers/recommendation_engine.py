from typing import List
from models.analysis_models import Finding, Recommendation, Severity, RootCauseCategory

class RecommendationEngine:
    """
    Generates deterministic, actionable remediation steps linked directly to test evidence.
    """

    @staticmethod
    def generate_recommendations(findings: List[Finding]) -> List[Recommendation]:
        recs: List[Recommendation] = []

        for f in findings:
            evidence_summary = f.inference.statement if f.inference else "Detected during diagnostic execution."
            
            if f.category == RootCauseCategory.DNS_ISSUE:
                recs.append(Recommendation(
                    priority=Severity.HIGH,
                    action="Verify DNS resolver IP address, domain spelling, and test resolving via alternate DNS (e.g. 8.8.8.8).",
                    reason="Domain resolution failed or returned incomplete DNS records.",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.NETWORK_REACHABILITY:
                recs.append(Recommendation(
                    priority=Severity.HIGH,
                    action="Inspect local gateway router connection, check physical network cabling or Wi-Fi state, and test ping to local gateway.",
                    reason="Target host did not respond to ICMP probe packets.",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.PORT_UNREACHABLE or f.category == RootCauseCategory.TCP_CONNECTIVITY:
                recs.append(Recommendation(
                    priority=Severity.HIGH,
                    action="Verify that target service process is active and local/network firewalls permit inbound TCP traffic on specified port.",
                    reason="TCP socket connection failed or was explicitly refused.",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.HTTP_SERVER_ERROR:
                recs.append(Recommendation(
                    priority=Severity.HIGH,
                    action="Check web application server logs, reverse proxy / load balancer health pools, and origin service status.",
                    reason="HTTP endpoint returned a 5xx server-side error while network transport layers succeeded.",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.HTTP_CLIENT_ERROR:
                recs.append(Recommendation(
                    priority=Severity.MEDIUM,
                    action="Check requested URI path, HTTP request headers, and client authentication tokens.",
                    reason="HTTP endpoint returned a 4xx client-side error (web server is online and accessible).",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.HIGH_LATENCY or f.category == RootCauseCategory.ORIGIN_PERFORMANCE:
                recs.append(Recommendation(
                    priority=Severity.MEDIUM,
                    action="Inspect server CPU/memory utilization, backend database query performance, and CDN caching rules.",
                    reason="Elevated HTTP response latency detected.",
                    evidence=evidence_summary
                ))

            elif f.category == RootCauseCategory.ROUTING:
                if f.severity != Severity.INFO:
                    recs.append(Recommendation(
                        priority=Severity.MEDIUM,
                        action="Check intermediate gateway routing tables and BGP path stability.",
                        reason="Traceroute failed to reach target destination.",
                        evidence=evidence_summary
                    ))

        return recs
