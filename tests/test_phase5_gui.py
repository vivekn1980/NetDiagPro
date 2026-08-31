import unittest
from engine.diagnostic_engine import DiagnosticEngine

class TestPhase5GUIProfiles(unittest.TestCase):
    def setUp(self):
        self.engine = DiagnosticEngine()

    def test_web_cdn_profile_routing(self):
        results = self.engine.run_diagnostic("127.0.0.1", profile="WEB/CDN")
        test_names = [r.test_name for r in results]
        self.assertIn("CDN & Edge Detector", test_names)
        self.assertIn("CDN Cache Diagnostics", test_names)
        self.assertNotIn("WAF & Rate Limit Diagnostics", test_names)

    def test_ott_profile_routing(self):
        results = self.engine.run_diagnostic("127.0.0.1", profile="OTT")
        test_names = [r.test_name for r in results]
        self.assertIn("OTT Manifest & DRM Diagnostics", test_names)
        self.assertIn("OTT Safe Segment Sampler", test_names)

    def test_security_profile_routing(self):
        results = self.engine.run_diagnostic("127.0.0.1", profile="SECURITY")
        test_names = [r.test_name for r in results]
        self.assertIn("WAF & Rate Limit Diagnostics", test_names)
        self.assertIn("Defensive DDoS & Overload Symptom Analyzer", test_names)

if __name__ == "__main__":
    unittest.main()
