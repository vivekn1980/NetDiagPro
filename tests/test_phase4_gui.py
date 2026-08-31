import unittest
from engine.diagnostic_engine import DiagnosticEngine

class TestPhase4GUI(unittest.TestCase):
    def setUp(self):
        self.engine = DiagnosticEngine()

    def test_standard_profile_suite(self):
        # Standard profile runs 8 base tests (Validation + 7 diagnostics)
        results = self.engine.run_diagnostic("127.0.0.1", profile="Standard")
        test_names = [r.test_name for r in results]

        self.assertEqual(len(results), 8)
        self.assertIn("Target Validation", test_names)
        self.assertIn("DNS Resolution", test_names)

    def test_custom_profile_suite(self):
        custom = {"tls_security": True, "mtu": True}
        results = self.engine.run_diagnostic("127.0.0.1", profile="Custom", custom_tests=custom)
        test_names = [r.test_name for r in results]

        self.assertIn("TLS / SSL Security Diagnostics", test_names)
        self.assertIn("Path MTU & Fragmentation Diagnostics", test_names)
        self.assertNotIn("Proxy & Local Interface Diagnostics", test_names)

if __name__ == "__main__":
    unittest.main()
