from typing import List
from models.result_models import TestResult
from models.analysis_models import (
    Finding, Observation, Severity, RootCauseCategory,
    RulePriority, Inference, ConfidenceLevel, Recommendation
)

class CDNRules:
    """
    Phase 5K/5L: CDN Performance & Cache Miss Penalty Analysis Rule.
    Correlates CDN indicators, cache status, and TTFB latency into non-overclaiming findings.
    """

    @staticmethod
    def evaluate(results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        findings: List[Finding] = []

        cdn_provider = ""
        cache_status = ""
        ttfb_ms = 0.0

        for r in results:
            m = r.metrics or {}
            if r.test_name == "CDN & Edge Detector":
                cdn_provider = m.get("cdn_provider", "")
            elif r.test_name == "CDN Cache Diagnostics":
                cache_status = m.get("cache_status", "")
            elif "HTTP" in r.test_name:
                ttfb_ms = m.get("ttfb_ms", 0.0)

        # Correlate CDN + Cache Miss + Elevated Response Time
        if cdn_provider and cdn_provider != "Unknown CDN Provider" and cache_status == "CACHE_MISS" and ttfb_ms > 400.0:
            obs = [o for o in observations if "CDN" in o.category or "Cache" in o.category or "HTTP" in o.category]
            inf = Inference(
                statement="Elevated response time observed after connection establishment on a CDN cache miss.",
                confidence=ConfidenceLevel.MEDIUM,
                supporting_observations=obs
            )
            rec = Recommendation(
                priority=Severity.MEDIUM,
                action="Optimize CDN cache TTL or origin header cacheability.",
                reason="Cache miss requires edge to fetch content from origin, introducing latency.",
                evidence=f"CDN: {cdn_provider}, Cache: CACHE_MISS, TTFB: {ttfb_ms} ms"
            )
            finding = Finding(
                title="CDN Cache Miss Latency Penalty Observed",
                severity=Severity.MEDIUM,
                category=RootCauseCategory.CDN_CACHE_MISS_PENALTY,
                priority=RulePriority.MEDIUM,
                observations=obs,
                inference=inf,
                possible_causes=[
                    "Origin fetch latency on CDN cache miss",
                    "Uncacheable request headers or short max-age TTL",
                    "Cold edge cache POP node"
                ],
                recommendations=[rec]
            )
            findings.append(finding)

        return findings
