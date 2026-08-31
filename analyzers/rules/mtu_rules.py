from typing import List
from models.result_models import TestResult, TestStatus
from models.analysis_models import (
    Observation, Finding, Severity, ConfidenceLevel, RulePriority, RootCauseCategory, Inference
)

class MTURules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []
        mtu_res = next((r for r in results if r.test_name == "Path MTU & Fragmentation Diagnostics"), None)
        if not mtu_res or not mtu_res.metrics:
            return findings

        metrics = mtu_res.metrics
        pmtu = metrics.get("ipv4_pmtu_bytes", 0)
        mtu_obs = [o for o in observations if o.category == "Local Network"]

        if pmtu > 0 and pmtu < 1500:
            if pmtu in [1492, 1480, 1472, 1460]:
                severity = Severity.LOW
                stmt = f"IPv4 Path MTU observed at {pmtu} bytes. This may be expected for PPPoE or tunnelled connectivity."
            else:
                severity = Severity.MEDIUM
                stmt = f"IPv4 Path MTU observed at {pmtu} bytes. Reduced Path MTU observed on network pathway."

            inference = Inference(
                statement=stmt,
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=mtu_obs
            )
            findings.append(Finding(
                title="Non-Standard Path MTU Observed",
                severity=severity,
                category=RootCauseCategory.LOCAL_NETWORK_CONFIGURATION,
                priority=RulePriority.LOW,
                observations=mtu_obs,
                inference=inference,
                possible_causes=[
                    "PPPoE or VPN tunnel encapsulation overhead",
                    "Path MTU discovery black-hole dropping oversized ICMP probes"
                ]
            ))

        return findings
