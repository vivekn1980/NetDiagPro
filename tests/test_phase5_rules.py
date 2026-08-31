import unittest
from models.result_models import TestResult, TestStatus
from models.analysis_models import Observation
from analyzers.rules.cdn_rules import CDNRules
from analyzers.rules.waf_rules import WAFRules
from analyzers.rules.ott_rules import OTTRules
from analyzers.correlation_engine import CorrelationEngine

class TestPhase5Rules(unittest.TestCase):
    def test_cdn_cache_miss_penalty_rule(self):
        res_cdn = TestResult(
            test_name="CDN & Edge Detector", status=TestStatus.PASS,
            start_time="", end_time="", duration=0.1, summary="Cloudflare", metrics={"cdn_provider": "Cloudflare"}
        )
        res_cache = TestResult(
            test_name="CDN Cache Diagnostics", status=TestStatus.PASS,
            start_time="", end_time="", duration=0.1, summary="MISS", metrics={"cache_status": "CACHE_MISS"}
        )
        res_http = TestResult(
            test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS,
            start_time="", end_time="", duration=0.1, summary="HTTP 200", metrics={"ttfb_ms": 650.0}
        )

        obs = [
            Observation("CDN", "Cloudflare detected", "CDN & Edge Detector"),
            Observation("Cache", "CACHE_MISS", "CDN Cache Diagnostics"),
            Observation("HTTP", "HTTP 200 in 650ms", "HTTP/HTTPS Endpoint Test")
        ]

        findings = CDNRules.evaluate([res_cdn, res_cache, res_http], obs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "CDN Cache Miss Latency Penalty Observed")

    def test_waf_block_rule(self):
        res_waf = TestResult(
            test_name="WAF & Rate Limit Diagnostics", status=TestStatus.WARNING,
            start_time="", end_time="", duration=0.1, summary="WAF block",
            metrics={"waf_classification": "WAF_INDICATOR", "status_code": 403, "matched_indicator": "cf-challenge"}
        )
        obs = [Observation("WAF", "WAF block 403", "WAF & Rate Limit Diagnostics")]

        findings = WAFRules.evaluate([res_waf], obs)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Web Application Firewall (WAF) Block Observed")

    def test_correlation_engine_registers_phase5_rules(self):
        engine = CorrelationEngine()
        self.assertIn(CDNRules, engine.rule_modules)
        self.assertIn(WAFRules, engine.rule_modules)
        self.assertIn(OTTRules, engine.rule_modules)

if __name__ == "__main__":
    unittest.main()
