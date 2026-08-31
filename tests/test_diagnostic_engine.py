import unittest
from engine.diagnostic_engine import DiagnosticEngine
from models.result_models import TestStatus

class TestDiagnosticEngine(unittest.TestCase):
    def test_invalid_target_rejection(self):
        engine = DiagnosticEngine()
        results = engine.run_diagnostic("invalid--target--name!!")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].test_name, "Target Validation")
        self.assertEqual(results[0].status, TestStatus.FAILED)

    def test_valid_target_engine_flow(self):
        engine = DiagnosticEngine()
        test_steps = []

        def callback(step_name, result):
            if result is None:
                test_steps.append(step_name)

        # Run diagnostic against localhost / 127.0.0.1
        results = engine.run_diagnostic("127.0.0.1", progress_callback=callback)

        self.assertTrue(len(results) >= 7)
        self.assertIn("Target Validation", test_steps)
        self.assertIn("DNS Resolution", test_steps)
        self.assertIn("Ping Execution", test_steps)

        # Confirm target validation passed
        self.assertEqual(results[0].status, TestStatus.PASS)

if __name__ == "__main__":
    unittest.main()
