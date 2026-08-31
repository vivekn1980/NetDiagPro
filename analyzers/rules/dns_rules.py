from typing import List, Optional
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class DNSRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        dns_res = next((r for r in results if r.test_name == "DNS Resolution"), None)
        ping_res = next((r for r in results if r.test_name == "Ping Execution"), None)
        tcp_res = next((r for r in results if r.test_name == "TCP Connectivity"), None)
        http_res = next((r for r in results if r.test_name == "HTTP/HTTPS Endpoint Test"), None)

        if not dns_res:
            return findings

        # Rule: DNS Resolution Failed
        if dns_res.status != TestStatus.PASS:
            # Check if all other tests also failed or were skipped
            all_other_failed = (
                (ping_res and ping_res.status == TestStatus.FAILED) and
                (tcp_res and tcp_res.status == TestStatus.FAILED)
            )

            dns_obs = [o for o in observations if o.category == "DNS"]

            if all_other_failed:
                # Total Failure Scenario: Do not overclaim DNS as definitive cause
                inference = Inference(
                    statement="DNS resolution and network transport tests both failed. The issue may be caused by DNS misconfiguration, local network disconnection, or gateway unreachability.",
                    confidence=ConfidenceLevel.MEDIUM,
                    supporting_observations=dns_obs
                )
                findings.append(Finding(
                    title="Likely DNS / Network Reachability Issue",
                    severity=Severity.HIGH,
                    category=RootCauseCategory.DNS_ISSUE,
                    priority=RulePriority.HIGH,
                    observations=dns_obs,
                    inference=inference,
                    possible_causes=[
                        "Configured DNS server is unreachable or failing to resolve queries",
                        "Local network interface is disconnected or lacking default gateway routing",
                        "Outbound DNS (UDP/TCP port 53) traffic is blocked by local firewall"
                    ]
                ))
            else:
                # DNS-Only Failure Scenario
                inference = Inference(
                    statement="Domain name resolution failed while lower-level network routing appears active.",
                    confidence=ConfidenceLevel.HIGH,
                    supporting_observations=dns_obs
                )
                findings.append(Finding(
                    title="DNS Resolution Issue",
                    severity=Severity.HIGH,
                    category=RootCauseCategory.DNS_ISSUE,
                    priority=RulePriority.HIGH,
                    observations=dns_obs,
                    inference=inference,
                    possible_causes=[
                        "DNS server IP address is invalid or unresponsive",
                        "Target domain name is misspelled or unregistered",
                        "DNS search domain or local hosts file configuration error"
                    ]
                ))

        return findings
