from typing import List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class ConnectivityRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        ping_res = next((r for r in results if r.test_name == "Ping Execution"), None)
        tcp_res = next((r for r in results if r.test_name == "TCP Connectivity"), None)
        http_res = next((r for r in results if r.test_name == "HTTP/HTTPS Endpoint Test"), None)

        reach_obs = [o for o in observations if o.category in ("REACHABILITY", "TCP")]

        # Rule: TCP Connectivity Failure (Ping Pass, TCP Fail)
        if ping_res and ping_res.status == TestStatus.PASS and tcp_res and tcp_res.status == TestStatus.FAILED:
            port = tcp_res.metrics.get("port", 443)
            err = tcp_res.metrics.get("error", "")

            inference = Inference(
                statement=f"ICMP Echo (Ping) succeeded, but TCP socket connection to port {port} failed ({err or 'connection refused/timeout'}).",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=reach_obs
            )
            findings.append(Finding(
                title=f"Port {port} Connectivity Issue",
                severity=Severity.HIGH,
                category=RootCauseCategory.PORT_UNREACHABLE,
                priority=RulePriority.HIGH,
                observations=reach_obs,
                inference=inference,
                possible_causes=[
                    f"Target host is active but service on TCP port {port} is not running or listening",
                    f"Firewall, security group, or network ACL is blocking TCP port {port}",
                    "Port forwarding or NAT mapping misconfiguration on target router"
                ]
            ))

        # Rule: ICMP Unreachable (Ping Fail)
        elif ping_res and ping_res.status == TestStatus.FAILED and (not tcp_res or tcp_res.status == TestStatus.FAILED):
            inference = Inference(
                statement="Host did not respond to ICMP Echo requests and TCP connection failed.",
                confidence=ConfidenceLevel.MEDIUM,
                supporting_observations=reach_obs
            )
            findings.append(Finding(
                title="Likely Host Unreachable / Network Reachability Issue",
                severity=Severity.HIGH,
                category=RootCauseCategory.NETWORK_REACHABILITY,
                priority=RulePriority.HIGH,
                observations=reach_obs,
                inference=inference,
                possible_causes=[
                    "Target device is powered off or disconnected from network",
                    "Network gateway or intermediate router routing failure",
                    "Host firewall drops all ICMP echo and TCP SYN probe packets"
                ]
            ))

        return findings
