import unittest
import threading
import time
import subprocess
import sys
from typing import List
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis
from models.session_model import DiagnosticSession, SessionStatus
from engine.command_runner import CommandRunner
from engine.diagnostic_engine import DiagnosticEngine
from gui.worker import DiagnosticWorker
from analyzers.health_scorer import HealthScorer

class TestCancellation(unittest.TestCase):
    def test_cancellation_before_diagnostic_starts(self):
        engine = DiagnosticEngine()
        cancel_event = threading.Event()
        cancel_event.set()  # Pre-cancelled

        results = engine.run_diagnostic("127.0.0.1", profile="Standard", cancel_event=cancel_event)
        
        # Target validation passes first, remaining tests should be SKIPPED
        self.assertGreater(len(results), 1)
        self.assertEqual(results[0].test_name, "Target Validation")
        for res in results[1:]:
            self.assertEqual(res.status, TestStatus.SKIPPED)
            self.assertIn("cancelled", res.summary.lower())

    def test_cancellation_between_tests(self):
        engine = DiagnosticEngine()
        cancel_event = threading.Event()

        def step_cb(test_name: str, result: TestResult):
            if result is not None and test_name == "DNS Resolution":
                cancel_event.set()  # Cancel right after DNS resolution test completes

        results = engine.run_diagnostic("127.0.0.1", progress_callback=step_cb, profile="Standard", cancel_event=cancel_event)
        
        self.assertEqual(results[0].test_name, "Target Validation")
        self.assertEqual(results[1].test_name, "DNS Resolution")
        self.assertNotEqual(results[1].status, TestStatus.SKIPPED)

        # All subsequent tests must be SKIPPED
        for res in results[2:]:
            self.assertEqual(res.status, TestStatus.SKIPPED)

    def test_cancellation_during_long_running_subprocess(self):
        cancel_event = threading.Event()

        # Run a long ping or sleep command in background thread
        cmd = ["ping", "-n", "30", "127.0.0.1"] if sys.platform == "win32" else ["sleep", "30"]
        
        start_t = time.time()
        
        def run_thread():
            return CommandRunner.run_command(cmd, timeout=30.0, cancel_event=cancel_event)

        # Trigger cancellation after 0.2s
        def cancel_trigger():
            time.sleep(0.2)
            cancel_event.set()

        t_trigger = threading.Thread(target=cancel_trigger)
        t_trigger.start()

        exit_code, stdout, stderr, duration = run_thread()
        t_trigger.join()

        elapsed = time.time() - start_t
        self.assertLess(elapsed, 5.0, "Command runner did not abort promptly upon cancellation request!")
        self.assertEqual(exit_code, 130)
        self.assertIn("cancelled", stderr.lower())

    def test_session_lifecycle_cancellation(self):
        session = DiagnosticSession(target_input="127.0.0.1", profile="Standard")
        session.start()
        self.assertEqual(session.status, SessionStatus.RUNNING)

        res = [
            TestResult("Target Validation", TestStatus.PASS, summary="Valid Target"),
            TestResult("DNS Resolution", TestStatus.SKIPPED, summary="Diagnostic cancelled by user.")
        ]
        
        session.cancel()
        session.test_results = res
        
        self.assertEqual(session.status, SessionStatus.CANCELLED)
        self.assertIsNotNone(session.completed_at)

    def test_gui_worker_cancellation_path(self):
        worker = DiagnosticWorker(target_input="127.0.0.1", profile="Standard")
        self.assertFalse(worker.cancel_event.is_set())
        
        worker.cancel()
        self.assertTrue(worker.cancel_event.is_set())

    def test_health_scorer_handles_cancelled_skipped_tests(self):
        results = [
            TestResult("DNS Resolution", TestStatus.PASS, summary="0.01s", metrics={"resolved_ip": "127.0.0.1"}),
            TestResult("Ping Execution", TestStatus.SKIPPED, summary="Diagnostic cancelled by user."),
            TestResult("TCP Connectivity", TestStatus.SKIPPED, summary="Diagnostic cancelled by user."),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.SKIPPED, summary="Diagnostic cancelled by user.")
        ]

        score, status = HealthScorer.calculate_score(results)
        # DNS Resolution passed (15/15 pts out of 15 max available). Remaining skipped tests excluded.
        self.assertEqual(score, 100)
        self.assertEqual(status, "HEALTHY")

if __name__ == "__main__":
    unittest.main()
