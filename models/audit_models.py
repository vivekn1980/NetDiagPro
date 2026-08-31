import uuid
import datetime
from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, Any, Optional
from reports.utils.redaction import SensitiveDataRedactor

class AuditEventType(Enum):
    CASE_CREATED = "CASE_CREATED"
    CASE_OPENED = "CASE_OPENED"
    CASE_UPDATED = "CASE_UPDATED"
    EVIDENCE_ADDED = "EVIDENCE_ADDED"
    EVIDENCE_REMOVED = "EVIDENCE_REMOVED"
    INVESTIGATION_STARTED = "INVESTIGATION_STARTED"
    INVESTIGATION_STEP_COMPLETED = "INVESTIGATION_STEP_COMPLETED"
    ROOT_CAUSE_CONFIRMED = "ROOT_CAUSE_CONFIRMED"
    ROOT_CAUSE_REFUTED = "ROOT_CAUSE_REFUTED"
    REMEDIATION_STARTED = "REMEDIATION_STARTED"
    VERIFICATION_STARTED = "VERIFICATION_STARTED"
    VERIFICATION_COMPLETED = "VERIFICATION_COMPLETED"
    CASE_VERIFIED = "CASE_VERIFIED"
    CASE_CLOSED = "CASE_CLOSED"
    NOTE_ADDED = "NOTE_ADDED"
    SESSION_ATTACHED = "SESSION_ATTACHED"
    EXPORT_CREATED = "EXPORT_CREATED"

@dataclass
class AuditEvent:
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    case_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    event_type: AuditEventType = AuditEventType.CASE_CREATED
    actor: str = "System/Operator"
    message: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        ev_type_str = self.event_type.value if hasattr(self.event_type, "value") else str(self.event_type)
        msg_out = self.message
        meta_out = dict(self.metadata) if isinstance(self.metadata, dict) else {"data": str(self.metadata)}

        if redact_sensitive:
            msg_out = SensitiveDataRedactor.redact_text(msg_out)
            meta_out = SensitiveDataRedactor.apply_redaction(meta_out)

        return {
            "event_id": self.event_id,
            "case_id": self.case_id,
            "timestamp": self.timestamp,
            "event_type": ev_type_str,
            "actor": self.actor,
            "message": msg_out,
            "metadata": meta_out
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEvent":
        ev_type_val = data.get("event_type", "CASE_CREATED")
        try:
            ev_type = AuditEventType(ev_type_val)
        except ValueError:
            ev_type = AuditEventType.CASE_CREATED

        return cls(
            event_id=data.get("event_id", str(uuid.uuid4())),
            case_id=data.get("case_id", ""),
            timestamp=data.get("timestamp", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            event_type=ev_type,
            actor=data.get("actor", "System/Operator"),
            message=data.get("message", ""),
            metadata=data.get("metadata", {})
        )
