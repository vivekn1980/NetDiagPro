from typing import List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class RoutingRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        tracert_res = next((r for r in results if r.test_name == "Traceroute"), None)
        if not tracert_res:
            return findings

        tracert_obs = [o for o in observations if o.category == "ROUTING"]
        metrics = tracert_res.metrics or {}
        reached = metrics.get("final_destination_reached", False)
        timeouts = metrics.get("timeout_hops", 0)

        # Rule: Intermediate traceroute hop ICMP filter (Destination reached)
        if reached and timeouts > 0:
            inference = Inference(
                statement=f"Traceroute successfully reached destination despite {timeouts} intermediate hop(s) timing out.",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=tracert_obs
            )
            findings.append(Finding(
                title="Intermediate Router ICMP Rate-Limiting",
                severity=Severity.INFO,
                category=RootCauseCategory.ROUTING,
                priority=RulePriority.LOW,
                observations=tracert_obs,
                inference=inference,
                possible_causes=[
                    "Intermediate core router drops ICMP TTL-expired messages by security policy",
                    "Transient router control-plane ICMP rate-limiting under high traffic load"
                ]
            ))

        # Rule: Traceroute failed to reach destination
        elif not reached and tracert_res.status == TestStatus.FAILED:
            inference = Inference(
                statement="Traceroute was unable to discover a complete network path to the target host.",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=tracert_obs
            )
            findings.append(Finding(
                title="Possible Routing / Reachability Issue",
                severity=Severity.HIGH,
                category=RootCauseCategory.ROUTING,
                priority=RulePriority.HIGH,
                observations=tracert_obs,
                inference=inference,
                possible_causes=[
                    "Upstream ISP routing blackhole or BGP routing table drop",
                    "Border gateway firewall blocking ICMP traceroute probe packets",
                    "Target IP address is offline or unassigned"
                ]
            ))

        return findings
