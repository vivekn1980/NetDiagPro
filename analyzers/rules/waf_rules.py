from typing import List
from models.result_models import TestResult
from models.analysis_models import (
    Finding, Observation, Severity, RootCauseCategory,
    RulePriority, Inference, ConfidenceLevel, Recommendation
)

class WAFRules:
    """
    Phase 5K/5L: WAF & Rate Limiting Analysis Rule.
    Correlates WAF indicators and rate limit responses into evidence-backed findings.
    """

    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        waf_cls = ""
        matched_ind = ""
        status_code = 0

        for r in results:
            if r.test_name == "WAF & Rate Limit Diagnostics":
                m = r.metrics or {}
                waf_cls = m.get("waf_classification", "")
                matched_ind = m.get("matched_indicator", "")
                status_code = m.get("status_code", 0)

        if waf_cls == "WAF_INDICATOR":
            obs = [o for o in observations if "WAF" in o.category]
            inf = Inference(
                statement=f"Web Application Firewall or security rule block observed (Status {status_code}).",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=obs
            )
            rec = Recommendation(
                priority=Severity.HIGH,
                action="Inspect WAF security log or verify client request headers/IP reputation.",
                reason="Edge or origin security filter blocked client request.",
                evidence=f"WAF Indicator: {matched_ind}"
            )
            findings.append(Finding(
                title="Web Application Firewall (WAF) Block Observed",
                severity=Severity.HIGH,
                category=RootCauseCategory.WAF_BLOCK,
                priority=RulePriority.HIGH,
                observations=obs,
                inference=inf,
                possible_causes=[
                    "WAF rule trigger on user-agent or client IP",
                    "Geographic IP restriction",
                    "Security challenge/block policy"
                ],
                recommendations=[rec]
            ))

        elif waf_cls == "RATE_LIMIT_INDICATOR":
            obs = [o for o in observations if "WAF" in o.category]
            inf = Inference(
                statement="HTTP rate-limiting or throttle response observed (Status 429).",
                confidence=ConfidenceLevel.HIGH,
                supporting_observations=obs
            )
            rec = Recommendation(
                priority=Severity.HIGH,
                action="Reduce client request velocity and honor Retry-After headers.",
                reason="Server or edge rate limiter is throttling client requests.",
                evidence=f"Rate Limit Indicator: {matched_ind}"
            )
            findings.append(Finding(
                title="Rate Limiting Response Observed",
                severity=Severity.HIGH,
                category=RootCauseCategory.RATE_LIMIT_EXCEEDED,
                priority=RulePriority.HIGH,
                observations=obs,
                inference=inf,
                possible_causes=[
                    "Client request threshold exceeded",
                    "API rate limit policy enforced"
                ],
                recommendations=[rec]
            ))

        return findings
