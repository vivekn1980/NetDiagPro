import uuid
import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from models.investigation_models import InvestigationState, InvestigationStep
from models.evidence_models import EvidenceItem
from models.audit_models import AuditEvent, AuditEventType
from reports.utils.redaction import SensitiveDataRedactor

@dataclass
class IncidentCase:
    case_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    title: str = "Incident Case"
    description: str = ""
    severity: str = "MEDIUM"                # INFO, LOW, MEDIUM, HIGH, CRITICAL
    category: str = "GENERAL"
    target: str = ""
    owner: str = "L1/L2 Incident Engineer"
    state: InvestigationState = InvestigationState.NEW
    initial_session_id: str = ""
    verification_session_id: str = ""
    evidence_items: List[EvidenceItem] = field(default_factory=list)
    audit_events: List[AuditEvent] = field(default_factory=list)
    investigation_steps: List[InvestigationStep] = field(default_factory=list)
    root_cause: Dict[str, Any] = field(default_factory=dict)
    resolution_summary: str = ""
    lessons_learned: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    knowledge_pattern_ids: List[str] = field(default_factory=list)
    knowledge_capture_status: str = "NOT_CAPTURED" # NOT_CAPTURED, PENDING_APPROVAL, CAPTURED, REJECTED
    metadata: Dict[str, Any] = field(default_factory=dict)


    def add_audit_event(self, event_type: AuditEventType, message: str, actor: str = "System/Operator", metadata: Optional[Dict[str, Any]] = None) -> AuditEvent:
        event = AuditEvent(
            case_id=self.case_id,
            event_type=event_type,
            actor=actor,
            message=message,
            metadata=metadata or {}
        )
        self.audit_events.append(event)
        self.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return event

    def add_evidence(self, item: EvidenceItem, actor: str = "System/Operator") -> EvidenceItem:
        item.case_id = self.case_id
        self.evidence_items.append(item)
        self.add_audit_event(
            event_type=AuditEventType.EVIDENCE_ADDED,
            message=f"Added evidence item: [{item.evidence_type.value if hasattr(item.evidence_type, 'value') else str(item.evidence_type)}] {item.title}",
            actor=actor,
            metadata={"evidence_id": item.evidence_id, "source": item.source}
        )
        return item

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        st_val = self.state.value if hasattr(self.state, "value") else str(self.state)
        tgt_val = SensitiveDataRedactor.redact_text(self.target) if redact_sensitive else self.target
        desc_val = SensitiveDataRedactor.redact_text(self.description) if redact_sensitive else self.description
        title_val = SensitiveDataRedactor.redact_text(self.title) if redact_sensitive else self.title
        rc_val = SensitiveDataRedactor.apply_redaction(dict(self.root_cause)) if redact_sensitive else dict(self.root_cause)

        ev_list = [e.to_dict(redact_sensitive=redact_sensitive) for e in self.evidence_items]
        audit_list = [a.to_dict(redact_sensitive=redact_sensitive) for a in self.audit_events]
        steps_list = [s.to_dict() for s in self.investigation_steps]

        return {
            "case_id": self.case_id,
            "session_id": self.session_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "title": title_val,
            "description": desc_val,
            "severity": self.severity,
            "category": self.category,
            "target": tgt_val,
            "owner": self.owner,
            "state": st_val,
            "initial_session_id": self.initial_session_id,
            "verification_session_id": self.verification_session_id,
            "evidence_items": ev_list,
            "audit_events": audit_list,
            "investigation_steps": steps_list,
            "root_cause": rc_val,
            "resolution_summary": SensitiveDataRedactor.redact_text(self.resolution_summary) if redact_sensitive else self.resolution_summary,
            "lessons_learned": [SensitiveDataRedactor.redact_text(l) for l in self.lessons_learned] if redact_sensitive else list(self.lessons_learned),
            "tags": list(self.tags),
            "knowledge_pattern_ids": list(self.knowledge_pattern_ids),
            "knowledge_capture_status": self.knowledge_capture_status,
            "metadata": SensitiveDataRedactor.apply_redaction(dict(self.metadata)) if redact_sensitive else dict(self.metadata)
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IncidentCase":
        st_val = data.get("state", "NEW")
        try:
            state_enum = InvestigationState(st_val)
        except ValueError:
            state_enum = InvestigationState.NEW

        ev_items = [EvidenceItem.from_dict(e) for e in data.get("evidence_items", [])]
        audit_evs = [AuditEvent.from_dict(a) for a in data.get("audit_events", [])]
        steps = [InvestigationStep.from_dict(s) for s in data.get("investigation_steps", [])]

        return cls(
            case_id=data.get("case_id", str(uuid.uuid4())),
            session_id=data.get("session_id", ""),
            created_at=data.get("created_at", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            updated_at=data.get("updated_at", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            title=data.get("title", "Incident Case"),
            description=data.get("description", ""),
            severity=data.get("severity", "MEDIUM"),
            category=data.get("category", "GENERAL"),
            target=data.get("target", ""),
            owner=data.get("owner", "L1/L2 Incident Engineer"),
            state=state_enum,
            initial_session_id=data.get("initial_session_id", ""),
            verification_session_id=data.get("verification_session_id", ""),
            evidence_items=ev_items,
            audit_events=audit_evs,
            investigation_steps=steps,
            root_cause=data.get("root_cause", {}),
            resolution_summary=data.get("resolution_summary", ""),
            lessons_learned=data.get("lessons_learned", []),
            tags=data.get("tags", []),
            knowledge_pattern_ids=data.get("knowledge_pattern_ids", []),
            knowledge_capture_status=data.get("knowledge_capture_status", "NOT_CAPTURED"),
            metadata=data.get("metadata", {})
        )

