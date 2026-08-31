from typing import List
from models.analysis_models import Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference, Observation
from models.result_models import TestResult, TestStatus

class HTTPRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        dns_res = next((r for r in results if r.test_name == "DNS Resolution"), None)
        ping_res = next((r for r in results if r.test_name == "Ping Execution"), None)
        tcp_res = next((r for r in results if r.test_name == "TCP Connectivity"), None)
        http_res = next((r for r in results if r.test_name == "HTTP/HTTPS Endpoint Test"), None)

        if not http_res:
            return findings

        status_code = http_res.metrics.get("status_code", 0)
        http_obs = [o for o in observations if o.category == "HTTP"]

        # Scenario: HTTP 5xx Server-Side Error
        if 500 <= status_code < 600:
            dns_ok = dns_res and dns_res.status == TestStatus.PASS
            tcp_ok = tcp_res and tcp_res.status == TestStatus.PASS

            if dns_ok and tcp_ok:
                inference = Inference(
                    statement=f"Network transport, DNS resolution, and TCP socket connection succeeded, while the HTTP endpoint returned server-side error HTTP {status_code}.",
                    confidence=ConfidenceLevel.HIGH,
                    supporting_observations=http_obs
                )
            else:
                inference = Inference(
                    statement=f"HTTP endpoint returned server-side error HTTP {status_code}.",
                    confidence=ConfidenceLevel.MEDIUM,
                    supporting_observations=http_obs
                )

            findings.append(Finding(
                title="Likely HTTP Service / Server-Side Error",
                severity=Severity.HIGH,
                category=RootCauseCategory.HTTP_SERVER_ERROR,
                priority=RulePriority.HIGH,
                observations=http_obs,
                inference=inference,
                possible_causes=[
                    "Web application or backend service process crashed or threw an unhandled exception",
                    "Reverse proxy (Nginx/HAProxy) or Load Balancer failed to communicate with upstream pool",
                    "CDN edge server or API Gateway upstream timeout / capacity exhaustion",
                    "Database connection pool depletion on application backend"
                ]
            ))

        # Scenario: HTTP 4xx Client / Resource Error
        elif 400 <= status_code < 500:
            inference = Inference(
                statement=f"HTTP endpoint returned status HTTP {status_code}. The network path and web server are operational, but the requested URI path or client request was rejected.",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=http_obs
            )
            findings.append(Finding(
                title=f"HTTP {status_code} Client / Resource Issue",
                severity=Severity.LOW if status_code == 404 else Severity.MEDIUM,
                category=RootCauseCategory.HTTP_CLIENT_ERROR,
                priority=RulePriority.MEDIUM,
                observations=http_obs,
                inference=inference,
                possible_causes=[
                    "Requested URL path does not exist on target web server (404 Not Found)",
                    "Authentication or API token missing / invalid (401 Unauthorized / 403 Forbidden)",
                    "Client query parameters or payload format invalid (400 Bad Request)"
                ]
            ))

        return findings
