import unittest
import uuid
import json
import threading
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis, ConfidenceLevel
from models.session_model import DiagnosticSession, SessionStatus
from models.timeline_model import DiagnosticTimelineEvent, EventType, EventSeverity
from engine.diagnostic_engine import DiagnosticEngine

class TestTimeline(unittest.TestCase):
    def test_timeline_event_creation(self):
        event = DiagnosticTimelineEvent(
            test_name="Ping Execution",
            message="Ping completed successfully with 0% loss",
            duration=1.23,
            status="PASS"
        )
        self.assertIsNotNone(event.event_id)
        val_uuid = uuid.UUID(event.event_id, version=4)
        self.assertEqual(str(val_uuid), event.event_id)
        self.assertIsNotNone(event.timestamp)
        self.assertEqual(event.event_type, EventType.SESSION_CREATED)
        self.assertEqual(event.severity, EventSeverity.INFO)

    def test_event_serialization(self):
        event = DiagnosticTimelineEvent(
            event_type=EventType.TEST_COMPLETED,
            severity=EventSeverity.SUCCESS,
            test_name="DNS Resolution",
            message="Resolved 127.0.0.1",
            duration=0.45,
            status="PASS"
        )
        d = event.to_dict()
        self.assertEqual(d["event_type"], "TEST_COMPLETED")
        self.assertEqual(d["severity"], "SUCCESS")
        self.assertEqual(d["test_name"], "DNS Resolution")
        self.assertEqual(d["duration"], 0.45)
        # Ensure JSON dumps works cleanly
        json_str = json.dumps(d)
        self.assertIn("TEST_COMPLETED", json_str)

    def test_session_stores_timeline_events(self):
        session = DiagnosticSession(target_input="127.0.0.1")
        session.start()
        self.assertEqual(len(session.timeline_events), 1)
        self.assertEqual(session.timeline_events[0].event_type, EventType.SESSION_STARTED)

        event = DiagnosticTimelineEvent(
            event_type=EventType.TEST_STARTED,
            severity=EventSeverity.INFO,
            test_name="TCP Connectivity"
        )
        session.add_timeline_event(event)
        self.assertEqual(len(session.timeline_events), 2)
        self.assertEqual(session.timeline_events[1].session_id, session.session_id)

    def test_engine_emits_timeline_events(self):
        engine = DiagnosticEngine()
        emitted_events: list[DiagnosticTimelineEvent] = []

        def event_cb(evt: DiagnosticTimelineEvent):
            emitted_events.append(evt)

        results = engine.run_diagnostic(
            "127.0.0.1",
            profile="Standard",
            event_callback=event_cb
        )

        self.assertGreater(len(emitted_events), 0)
        types = [e.event_type for e in emitted_events]
        self.assertIn(EventType.SESSION_STARTED, types)
        self.assertIn(EventType.TEST_STARTED, types)
        self.assertIn(EventType.TEST_COMPLETED, types)

    def test_cancellation_timeline_events(self):
        engine = DiagnosticEngine()
        emitted_events: list[DiagnosticTimelineEvent] = []
        cancel_event = threading.Event()
        cancel_event.set()  # Pre-cancelled

        def event_cb(evt: DiagnosticTimelineEvent):
            emitted_events.append(evt)

        results = engine.run_diagnostic(
            "127.0.0.1",
            profile="Standard",
            cancel_event=cancel_event,
            event_callback=event_cb
        )

        types = [e.event_type for e in emitted_events]
        self.assertIn(EventType.TEST_SKIPPED, types)

    def test_session_serialization_compatibility(self):
        session = DiagnosticSession(target_input="example.com")
        session.start()
        session.add_timeline_event(DiagnosticTimelineEvent(
            event_type=EventType.TEST_COMPLETED,
            severity=EventSeverity.SUCCESS,
            message="Test passed"
        ))
        session.complete([])

        d = session.to_dict(redact_sensitive=True)
        self.assertIn("timeline", d)
        self.assertGreater(len(d["timeline"]), 0)
        self.assertEqual(d["timeline"][0]["event_type"], "SESSION_STARTED")

if __name__ == "__main__":
    unittest.main()
