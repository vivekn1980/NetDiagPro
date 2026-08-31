import unittest
from models.result_models import TargetInfo, TestStatus
from models.phase5_models import CDNProvider, CDNEvidence
from diagnostics.cdn_detector import CDNDetectorTest

class TestCDNDetector(unittest.TestCase):
    def setUp(self):
        self.detector = CDNDetectorTest()

    def test_synthesize_evidence_cloudflare_high(self):
        evidence = [
            CDNEvidence(
                provider=CDNProvider.CLOUDFLARE,
                evidence_type="HEADER_PROVIDER_SPECIFIC",
                evidence_value="cf-ray: 8492048290-LHR",
                confidence_weight=1.0,
                reason="CF-RAY response header observed."
            ),
            CDNEvidence(
                provider=CDNProvider.CLOUDFLARE,
                evidence_type="HEADER_SERVER",
                evidence_value="Server: cloudflare",
                confidence_weight=0.5,
                reason="Server header"
            )
        ]
        res = self.detector._synthesize_evidence(evidence, pop_id="LHR")

        self.assertEqual(res.provider, CDNProvider.CLOUDFLARE)
        self.assertEqual(res.confidence, "HIGH")
        self.assertEqual(res.pop_identifier, "LHR")
        self.assertFalse(res.is_conflicting)

    def test_synthesize_evidence_conflicting(self):
        evidence = [
            CDNEvidence(
                provider=CDNProvider.CLOUDFLARE,
                evidence_type="HEADER_PROVIDER_SPECIFIC",
                evidence_value="cf-ray: 123",
                confidence_weight=1.0,
                reason=""
            ),
            CDNEvidence(
                provider=CDNProvider.AKAMAI,
                evidence_type="HEADER_PROVIDER_SPECIFIC",
                evidence_value="x-akamai-transformed: foo",
                confidence_weight=1.0,
                reason=""
            )
        ]
        res = self.detector._synthesize_evidence(evidence, pop_id=None)

        self.assertTrue(res.is_conflicting)
        self.assertEqual(res.provider, CDNProvider.UNKNOWN)

    def test_timing_breakdown_rationale(self):
        timing = CDNDetectorTest.calculate_timing_breakdown(
            dns_ms=15.0, tcp_ms=20.0, tls_ms=45.0, ttfb_ms=650.0, transfer_ms=50.0
        )
        self.assertEqual(timing["ttfb_ms"], 650.0)
        self.assertEqual(timing["total_delivery_ms"], 780.0)
        self.assertIn("Elevated response time observed after connection establishment.", timing["performance_rationale"])

    def test_execute_against_loopback(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.detector.execute(t_info)

        self.assertEqual(res.status, TestStatus.PASS)
        self.assertIn("cdn_provider", res.metrics)

if __name__ == "__main__":
    unittest.main()
