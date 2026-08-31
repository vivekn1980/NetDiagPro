from typing import List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class DNSDeepRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        deep_dns = next((r for r in results if r.test_name == "Deep DNS Diagnostics"), None)
        if not deep_dns or deep_dns.status == TestStatus.SKIPPED:
            return findings

        metrics = deep_dns.metrics if isinstance(deep_dns.metrics, dict) else {}
        consistency = metrics.get("consistency_status", "CONSISTENT")
        comparisons = metrics.get("resolver_comparisons", [])

        dns_obs = [o for o in observations if o.category == "DNS"]

        # Rule 1: Resolver Inconsistency without CDN evidence
        if consistency == "INCONSISTENT":
            findings.append(Finding(
                title="Inconsistent DNS Resolver Responses",
                severity=Severity.WARNING,
                category=RootCauseCategory.DNS_ISSUE,
                priority=RulePriority.MEDIUM,
                observations=dns_obs,
                inference=Inference(
                    statement="Public DNS resolvers returned differing IP answers for target domain without evidence of CDN/GeoDNS backing.",
                    confidence=ConfidenceLevel.MEDIUM,
                    supporting_observations=dns_obs
                ),
                possible_causes=[
                    "DNS record propagation in progress following recent zone update",
                    "Resolver-specific filtering, split-horizon, or geo-policy differences",
                    "Unannounced load balancing migration"
                ]
            ))

        # Rule 2: System Resolver Latency Spike vs Public Resolvers
        comp_a = next((c for c in comparisons if c.get("record_type") == "A"), None)
        if comp_a and isinstance(comp_a, dict):
            r_results = comp_a.get("resolver_results", [])
            sys_r = next((r for r in r_results if r.get("resolver_name") == "System"), None)
            pub_lats = [r.get("response_time_ms", 0.0) for r in r_results if r.get("resolver_name") != "System" and r.get("status") == "SUCCESS"]

            if sys_r and sys_r.get("status") == "SUCCESS" and pub_lats:
                sys_lat = sys_r.get("response_time_ms", 0.0)
                pub_avg = sum(pub_lats) / len(pub_lats)
                if sys_lat >= 150.0 and sys_lat >= (pub_avg * 2.5):
                    findings.append(Finding(
                        title="Substantial System DNS Resolver Latency",
                        severity=Severity.WARNING,
                        category=RootCauseCategory.DNS_ISSUE,
                        priority=RulePriority.MEDIUM,
                        observations=dns_obs,
                        inference=Inference(
                            statement=f"System DNS resolver response time ({sys_lat:.0f} ms) is substantially slower than public DNS resolvers (Avg {pub_avg:.0f} ms).",
                            confidence=ConfidenceLevel.HIGH,
                            supporting_observations=dns_obs
                        ),
                        possible_causes=[
                            "Overloaded local router or upstream ISP recursive resolver",
                            "High network round-trip latency to configured local DNS server",
                            "Local DNS resolver cache misses or internal timeout retries"
                        ]
                    ))

        return findings
