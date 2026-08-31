from typing import List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class LatencyRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        ping_res = next((r for r in results if r.test_name == "Ping Execution"), None)
        http_res = next((r for r in results if r.test_name == "HTTP/HTTPS Endpoint Test"), None)

        # Rule: High HTTP Response Time (> 2500ms) with PASS status
        if http_res and http_res.status == TestStatus.PASS:
            resp_time = http_res.metrics.get("response_time_ms", 0.0)
            if resp_time > 2500.0:
                http_obs = [o for o in observations if o.category == "HTTP"]
                inference = Inference(
                    statement=f"HTTP endpoint responded successfully, but response time is elevated ({resp_time:.0f} ms).",
                    confidence=ConfidenceLevel.MEDIUM,
                    supporting_observations=http_obs
                )
                findings.append(Finding(
                    title="Elevated HTTP Response Time",
                    severity=Severity.MEDIUM,
                    category=RootCauseCategory.HIGH_LATENCY,
                    priority=RulePriority.MEDIUM,
                    observations=http_obs,
                    inference=inference,
                    possible_causes=[
                        "Application server heavy backend database query processing",
                        "High geographic distance or un-cached CDN origin fetch latency",
                        "Server CPU or memory saturation under heavy traffic load"
                    ]
                ))

        # Rule: High ICMP Ping Latency (> 200ms)
        if ping_res and ping_res.status == TestStatus.PASS:
            avg_lat = ping_res.metrics.get("avg_latency_ms")
            if avg_lat and avg_lat > 200:
                ping_obs = [o for o in observations if o.category == "REACHABILITY"]
                inference = Inference(
                    statement=f"ICMP Echo latency is elevated (average {avg_lat} ms).",
                    confidence=ConfidenceLevel.MEDIUM,
                    supporting_observations=ping_obs
                )
                findings.append(Finding(
                    title="Elevated Network RTT Latency",
                    severity=Severity.LOW,
                    category=RootCauseCategory.HIGH_LATENCY,
                    priority=RulePriority.LOW,
                    observations=ping_obs,
                    inference=inference,
                    possible_causes=[
                        "Geographic distance to remote host",
                        "Wireless Wi-Fi signal interference or bufferbloat",
                        "Sub-optimal ISP routing or congested internet exchange link"
                    ]
                ))

        return findings
