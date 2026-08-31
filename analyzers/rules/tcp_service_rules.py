from typing import List
from models.result_models import TestResult, TestStatus
from models.analysis_models import (
    Observation, Finding, Severity, ConfidenceLevel, RulePriority, RootCauseCategory, Inference
)

class TCPServiceRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []
        tcp_svc_res = next((r for r in results if r.test_name == "TCP Service Ports Diagnostics"), None)
        if not tcp_svc_res or not tcp_svc_res.metrics:
            return findings

        metrics = tcp_svc_res.metrics
        timed_out = metrics.get("timed_out_ports_count", 0)
        tcp_obs = [o for o in observations if o.category == "TCP Connectivity"]

        if timed_out > 0:
            inference = Inference(
                statement=f"{timed_out} probed TCP service port(s) timed out (firewall drop or host unreachable).",
                confidence=ConfidenceLevel.MEDIUM,
                supporting_observations=tcp_obs
            )
            findings.append(Finding(
                title="Service Ports Filtered or Unreachable",
                severity=Severity.LOW,
                category=RootCauseCategory.TCP_CONNECTIVITY,
                priority=RulePriority.LOW,
                observations=tcp_obs,
                inference=inference,
                possible_causes=[
                    "Outbound network firewall blocking specific TCP service ports",
                    "Target host firewall dropping connection requests"
                ]
            ))

        return findings
