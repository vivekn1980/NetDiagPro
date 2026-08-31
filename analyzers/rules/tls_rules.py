from typing import List
from models.result_models import TestResult, TestStatus
from models.analysis_models import (
    Observation, Finding, Severity, ConfidenceLevel, RulePriority, RootCauseCategory, Inference
)

class TLSRules:
    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []
        tls_res = next((r for r in results if r.test_name == "TLS / SSL Security Diagnostics"), None)
        if not tls_res or not tls_res.metrics:
            return findings

        metrics = tls_res.metrics
        reason = metrics.get("failure_reason", "")
        days_expiry = metrics.get("days_until_expiry", 0)
        cert_subject = metrics.get("cert_subject", "Unknown")
        tls_obs = [o for o in observations if o.category == "Security"]

        if reason == "CERTIFICATE_EXPIRED":
            inference = Inference(
                statement=f"The presented TLS certificate for '{cert_subject}' has expired.",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=tls_obs
            )
            findings.append(Finding(
                title="TLS Certificate Expired",
                severity=Severity.HIGH,
                category=RootCauseCategory.TLS_ISSUE,
                priority=RulePriority.HIGH,
                observations=tls_obs,
                inference=inference,
                possible_causes=[
                    "Certificate validity period has lapsed without renewal",
                    "Server clock skew or incorrect client system date"
                ]
            ))
        elif reason == "HOSTNAME_MISMATCH":
            inference = Inference(
                statement=f"The certificate Subject CN ('{cert_subject}') does not match target hostname.",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=tls_obs
            )
            findings.append(Finding(
                title="TLS Certificate Hostname Mismatch",
                severity=Severity.HIGH,
                category=RootCauseCategory.TLS_ISSUE,
                priority=RulePriority.HIGH,
                observations=tls_obs,
                inference=inference,
                possible_causes=[
                    "Web server misconfiguration binding incorrect certificate",
                    "Domain pointing to wrong server IP address"
                ]
            ))
        elif tls_res.status == TestStatus.PASS and days_expiry <= 14:
            inference = Inference(
                statement=f"The TLS certificate for '{cert_subject}' will expire in {days_expiry} day(s).",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=tls_obs
            )
            findings.append(Finding(
                title="TLS Certificate Expiring Soon",
                severity=Severity.LOW,
                category=RootCauseCategory.TLS_ISSUE,
                priority=RulePriority.LOW,
                observations=tls_obs,
                inference=inference,
                possible_causes=["Proactive SSL renewal deadline approaching"]
            ))

        return findings
