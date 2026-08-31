import threading
from PySide6.QtCore import QThread, Signal
from typing import List, Optional, Dict, Any
from models.result_models import TestResult
from models.timeline_model import DiagnosticTimelineEvent
from engine.diagnostic_engine import DiagnosticEngine

class DiagnosticWorker(QThread):
    """
    Background worker thread executing DiagnosticEngine off the main GUI thread
    with cooperative thread-safe cancellation and live timeline event forwarding.
    """
    step_started = Signal(str)                   # Test name starting
    step_completed = Signal(object)             # TestResult object
    diagnostic_finished = Signal(list)          # List of all TestResult objects
    error_occurred = Signal(str)
    timeline_event = Signal(object)             # DiagnosticTimelineEvent object

    def __init__(self, target_input: str, profile: str = "Standard", custom_tests: Optional[Dict[str, bool]] = None):
        super().__init__()
        self.target_input = target_input
        self.profile = profile
        self.custom_tests = custom_tests
        self.engine = DiagnosticEngine()
        self.cancel_event = threading.Event()

    def cancel(self):
        """Triggers cancellation request event for engine and command runner."""
        self.cancel_event.set()

    def run(self):
        def progress_cb(test_name: str, result: Optional[TestResult]):
            if result is None:
                self.step_started.emit(test_name)
            else:
                self.step_completed.emit(result)

        def event_cb(evt: DiagnosticTimelineEvent):
            self.timeline_event.emit(evt)

        try:
            results = self.engine.run_diagnostic(
                self.target_input,
                progress_callback=progress_cb,
                profile=self.profile,
                custom_tests=self.custom_tests,
                cancel_event=self.cancel_event,
                event_callback=event_cb
            )
            self.diagnostic_finished.emit(results)
        except Exception as e:
            self.error_occurred.emit(str(e))
