import time
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import DDoSSymptomResult
from utils.logger import logger

class DDoSSymptomTest:
    """
    Phase 5E: Defensive Client-Side DDoS Symptom & Overload Analyzer.
    Passively evaluates HTTP 429, HTTP 503, connection timeouts, and latency spikes.
    Strictly defensive — does NOT flood or generate artificial traffic.
    Enforces mandatory client-side disclaimer wording ("DDoS activity cannot be confirmed").
    """

    def __init__(self):
        self.name = "Defensive DDoS & Overload Symptom Analyzer"

    def execute(self, target_info: TargetInfo, previous_results: Optional[List[TestResult]] = None) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        logger.info(f"Initiating Defensive DDoS/Overload Symptom Analysis for '{target_info.hostname}'")

        analysis_res = self.analyze_symptoms(previous_results or [])

        duration = time.time() - start_t
        status = TestStatus.WARNING if analysis_res.symptom_observed else TestStatus.PASS

        metrics: Dict[str, Any] = {
            "symptom_observed": analysis_res.symptom_observed,
            "rate_limiting_detected": analysis_res.rate_limiting_detected,
            "service_unreachable": analysis_res.service_unreachable,
            "latency_anomaly": analysis_res.latency_anomaly,
            "summary": analysis_res.summary,
            "defensive_disclaimer": "DDoS activity cannot be confirmed from client-side diagnostics."
        }

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command="Passive Diagnostic Evidence Correlation",
            exit_code=0,
            summary=analysis_res.summary,
            metrics=metrics
        )

    def analyze_symptoms(self, results: List[TestResult]) -> DDoSSymptomResult:
        rate_limited = False
        unreachable = False
        latency_spike = False

        for r in results:
            name = r.test_name
            metrics = r.metrics or {}

            # Check for HTTP 429 Rate Limiting
            if "HTTP" in name:
                status_code = metrics.get("status_code", 0)
                if status_code == 429:
                    rate_limited = True
                elif status_code == 503:
                    unreachable = True

            # Check for WAF classification
            if name == "WAF & Rate Limit Diagnostics":
                waf_cls = metrics.get("waf_classification", "")
                if waf_cls == "RATE_LIMIT_INDICATOR":
                    rate_limited = True

            # Check Ping / Latency spikes
            if name == "Ping Execution":
                avg_lat = metrics.get("avg_latency_ms", 0.0)
                if avg_lat and avg_lat > 500.0:
                    latency_spike = True

        symptom_observed = (rate_limited or unreachable or latency_spike)

        if rate_limited:
            summary = "Observed symptoms may be consistent with rate limiting or service throttle protection. DDoS activity cannot be confirmed from client-side diagnostics."
        elif unreachable:
            summary = "Observed symptoms (HTTP 503 / Service Unavailable) may be consistent with origin overload. DDoS activity cannot be confirmed from client-side diagnostics."
        elif latency_spike:
            summary = "Elevated latency spikes observed. DDoS activity cannot be confirmed from client-side diagnostics."
        else:
            summary = "No client-side symptoms of rate limiting or origin service overload observed."

        return DDoSSymptomResult(
            symptom_observed=symptom_observed,
            rate_limiting_detected=rate_limited,
            service_unreachable=unreachable,
            latency_anomaly=latency_spike,
            summary=summary
        )
