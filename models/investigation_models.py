import uuid
import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional

from reports.utils.redaction import SensitiveDataRedactor

class InvestigationState(Enum):
    NEW = "NEW"
    INVESTIGATING = "INVESTIGATING"
    EVIDENCE_COLLECTED = "EVIDENCE_COLLECTED"
    ROOT_CAUSE_IDENTIFIED = "ROOT_CAUSE_IDENTIFIED"
    REMEDIATION_IN_PROGRESS = "REMEDIATION_IN_PROGRESS"
    VERIFICATION_REQUIRED = "VERIFICATION_REQUIRED"
    VERIFIED = "VERIFIED"
    CLOSED = "CLOSED"

class EvidenceType(Enum):
    DIRECT = "DIRECT"
    CORRELATED = "CORRELATED"
    HISTORICAL = "HISTORICAL"
    CONTRADICTING = "CONTRADICTING"
    MISSING = "MISSING"

@dataclass
class InvestigationEvidence:
    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    category: str = "GENERAL"
    source_test: str = ""
    observation: str = ""
    evidence_type: EvidenceType = EvidenceType.DIRECT
    severity: str = "INFO"
    confidence: str = "HIGH"
    supports: List[str] = field(default_factory=list)
    contradicts: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "evidence_id": self.evidence_id,
            "category": self.category,
            "source_test": self.source_test,
            "observation": self.observation,
            "evidence_type": self.evidence_type.value if isinstance(self.evidence_type, EvidenceType) else str(self.evidence_type),
            "severity": self.severity,
            "confidence": self.confidence,
            "supports": self.supports,
            "contradicts": self.contradicts,
            "timestamp": self.timestamp,
            "metadata": self.metadata
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class InvestigationStep:
    step_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    sequence: int = 1
    title: str = ""
    description: str = ""
    reason: str = ""
    priority: str = "P2"
    status: str = "PENDING"  # PENDING, IN_PROGRESS, COMPLETED, SKIPPED
    verification_method: str = ""

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "step_id": self.step_id,
            "sequence": self.sequence,
            "title": self.title,
            "description": self.description,
            "reason": self.reason,
            "priority": self.priority,
            "status": self.status,
            "verification_method": self.verification_method
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d

@dataclass
class IncidentInvestigation:
    investigation_id: str = field(default_factory=lambda: f"INV-{uuid.uuid4().hex[:8].upper()}")
    session_id: str = ""
    state: InvestigationState = InvestigationState.NEW
    started_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    evidence: List[InvestigationEvidence] = field(default_factory=list)
    investigation_steps: List[InvestigationStep] = field(default_factory=list)
    primary_root_cause: Dict[str, Any] = field(default_factory=dict)
    alternative_causes: List[Dict[str, Any]] = field(default_factory=list)
    confidence: str = "HIGH"
    verification_status: str = "UNVERIFIED"  # PENDING, VERIFIED, REFUTED, UNVERIFIED
    notes: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        d = {
            "investigation_id": self.investigation_id,
            "session_id": self.session_id,
            "state": self.state.value if isinstance(self.state, InvestigationState) else str(self.state),
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "evidence": [e.to_dict(redact_sensitive=redact_sensitive) for e in self.evidence],
            "investigation_steps": [s.to_dict(redact_sensitive=redact_sensitive) for s in self.investigation_steps],
            "primary_root_cause": self.primary_root_cause,
            "alternative_causes": self.alternative_causes,
            "confidence": self.confidence,
            "verification_status": self.verification_status,
            "notes": self.notes
        }
        if redact_sensitive:
            d = SensitiveDataRedactor.apply_redaction(d, "")
        return d
