import unittest
import uuid
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis, ConfidenceLevel
from models.session_model import DiagnosticSession, SessionStatus

class TestSessionModel(unittest.TestCase):
    def test_session_uuid4_creation(self):
        session = DiagnosticSession(target_input="example.com")
        self.assertIsNotNone(session.session_id)
        # Verify valid UUID4 string
        val_uuid = uuid.UUID(session.session_id, version=4)
        self.assertEqual(str(val_uuid), session.session_id)
        self.assertEqual(session.status, SessionStatus.CREATED)
        self.assertIsNotNone(session.created_at)
        self.assertIsNone(session.started_at)
        self.assertIsNone(session.completed_at)

    def test_session_lifecycle(self):
        session = DiagnosticSession(target_input="8.8.8.8", profile="Advanced")
        session.start()
        self.assertEqual(session.status, SessionStatus.RUNNING)
        self.assertIsNotNone(session.started_at)

        res = TestResult("Ping Execution", TestStatus.PASS, summary="0% loss", metrics={"packet_loss_pct": 0.0})
        analysis = DiagnosticAnalysis(
            overall_status="HEALTHY",
            health_score=100,
            primary_finding=None,
            findings=[],
            observations=[],
            inferences=[],
            recommendations=[],
            root_cause_categories=[],
            confidence=ConfidenceLevel.HIGH,
            analyzed_tests_count=1,
            timestamp="2026-08-27 12:00:00"
        )

        session.complete([res], analysis)
        self.assertEqual(session.status, SessionStatus.COMPLETED)
        self.assertIsNotNone(session.completed_at)
        self.assertEqual(len(session.test_results), 1)
        self.assertEqual(session.health_scores["overall_score"], 100)

    def test_session_redaction(self):
        res = TestResult(
            "Local Network Configuration",
            TestStatus.PASS,
            summary="Physical Address: 00-1A-2B-3C-4D-5E",
            raw_output="Adapter Ethernet 1:\n  Physical Address: 00-1A-2B-3C-4D-5E\n  IPv4 Address: 192.168.1.105\n  User: C:\\Users\\admin\\Desktop"
        )
        session = DiagnosticSession(target_input="192.168.1.105")
        session.start()
        session.complete([res])

        serialized = session.to_dict(redact_sensitive=True)
        raw_out = serialized["test_results"][0]["raw_output"]
        
        self.assertNotIn("00-1A-2B-3C-4D-5E", raw_out)
        self.assertNotIn("192.168.1.105", raw_out)
        self.assertNotIn("C:\\Users\\admin\\", raw_out)
        self.assertIn("[REDACTED_MAC]", raw_out)
        self.assertIn("[REDACTED_LOCAL_IP]", raw_out)

if __name__ == "__main__":
    unittest.main()
