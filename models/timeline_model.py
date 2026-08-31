import uuid
import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, Optional

class EventType(Enum):
    SESSION_CREATED = "SESSION_CREATED"
    SESSION_STARTED = "SESSION_STARTED"
    TEST_STARTED = "TEST_STARTED"
    TEST_COMPLETED = "TEST_COMPLETED"
    TEST_FAILED = "TEST_FAILED"
    TEST_SKIPPED = "TEST_SKIPPED"
    TEST_CANCELLED = "TEST_CANCELLED"
    WARNING = "WARNING"
    ERROR = "ERROR"
    ANALYSIS_STARTED = "ANALYSIS_STARTED"
    ANALYSIS_COMPLETED = "ANALYSIS_COMPLETED"
    REPORT_GENERATED = "REPORT_GENERATED"
    CANCELLATION_REQUESTED = "CANCELLATION_REQUESTED"
    SESSION_COMPLETED = "SESSION_COMPLETED"
    SESSION_CANCELLED = "SESSION_CANCELLED"
    SESSION_FAILED = "SESSION_FAILED"
    HISTORICAL_COMPARISON_STARTED = "HISTORICAL_COMPARISON_STARTED"
    HISTORICAL_COMPARISON_COMPLETED = "HISTORICAL_COMPARISON_COMPLETED"
    HISTORICAL_CHANGE_DETECTED = "HISTORICAL_CHANGE_DETECTED"
    DEEP_DNS_STARTED = "DEEP_DNS_STARTED"
    DEEP_DNS_COMPLETED = "DEEP_DNS_COMPLETED"
    DNS_RESOLVER_QUERY = "DNS_RESOLVER_QUERY"
    DNS_INCONSISTENCY_DETECTED = "DNS_INCONSISTENCY_DETECTED"
    INCIDENT_ANALYSIS_STARTED = "INCIDENT_ANALYSIS_STARTED"
    INCIDENT_ANALYSIS_COMPLETED = "INCIDENT_ANALYSIS_COMPLETED"
    ROOT_CAUSE_IDENTIFIED = "ROOT_CAUSE_IDENTIFIED"
    CORRELATED_FINDING = "CORRELATED_FINDING"
    # Sub-Phase 6G Timeline Events
    ROOT_CAUSE_ANALYSIS_STARTED = "ROOT_CAUSE_ANALYSIS_STARTED"
    CAUSAL_GRAPH_BUILT = "CAUSAL_GRAPH_BUILT"
    CONTRADICTION_DETECTED = "CONTRADICTION_DETECTED"
    ROOT_CAUSE_CONFIDENCE_UPDATED = "ROOT_CAUSE_CONFIDENCE_UPDATED"
    REMEDIATION_GENERATED = "REMEDIATION_GENERATED"
    ROOT_CAUSE_ANALYSIS_COMPLETED = "ROOT_CAUSE_ANALYSIS_COMPLETED"
    # Sub-Phase 6H Timeline Events
    INVESTIGATION_STARTED = "INVESTIGATION_STARTED"
    EVIDENCE_COLLECTED = "EVIDENCE_COLLECTED"
    INVESTIGATION_STEP_STARTED = "INVESTIGATION_STEP_STARTED"
    INVESTIGATION_STEP_COMPLETED = "INVESTIGATION_STEP_COMPLETED"
    ROOT_CAUSE_CONFIRMED = "ROOT_CAUSE_CONFIRMED"
    ROOT_CAUSE_REFUTED = "ROOT_CAUSE_REFUTED"
    VERIFICATION_STARTED = "VERIFICATION_STARTED"
    VERIFICATION_COMPLETED = "VERIFICATION_COMPLETED"
    INVESTIGATION_CLOSED = "INVESTIGATION_CLOSED"


class EventSeverity(Enum):
    INFO = "INFO"
    SUCCESS = "SUCCESS"
    WARNING = "WARNING"
    ERROR = "ERROR"

@dataclass
class DiagnosticTimelineEvent:
    """
    Dataclass representing a discrete execution event in the incident diagnostic timeline.
    """
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    event_type: EventType = EventType.SESSION_CREATED
    severity: EventSeverity = EventSeverity.INFO
    test_name: str = ""
    message: str = ""
    duration: float = 0.0
    status: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes timeline event to a structured JSON-safe dictionary."""
        return {
            "event_id": self.event_id,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type.value if isinstance(self.event_type, EventType) else str(self.event_type),
            "severity": self.severity.value if isinstance(self.severity, EventSeverity) else str(self.severity),
            "test_name": self.test_name,
            "message": self.message,
            "duration": round(self.duration, 3),
            "status": self.status,
            "metadata": self.metadata
        }
