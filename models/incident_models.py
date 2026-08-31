import uuid
import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional

class IncidentSeverity(Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class IncidentCategory(Enum):
    DNS = "DNS"
    NETWORK = "NETWORK"
    TCP = "TCP"
    HTTP = "HTTP"
    TLS = "TLS"
    CDN = "CDN"
    WAF = "WAF"
    RATE_LIMIT = "RATE_LIMIT"
    MTU = "MTU"
    OTT = "OTT"
    DRM = "DRM"
    SECURITY = "SECURITY"
    PERFORMANCE = "PERFORMANCE"
    UNKNOWN = "UNKNOWN"

@dataclass
class EvidenceItem:
    """
    Dataclass representing a discrete telemetry observation or metric comparison
    used as evidence in root cause correlation.
    """
    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])
    source_test: str = ""
    category: str = ""
    description: str = ""
    observed_value: Any = None
    expected_value: Any = None
    severity: str = "INFO"
    confidence: str = "HIGH"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        """Serializes EvidenceItem to a JSON-safe dictionary."""
        d_val = str(self.observed_value)
        e_val = str(self.expected_value)

        if redact_sensitive:
            import re
            # Redact IPs / MACs from evidence descriptions if needed
            d_val = re.sub(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', '[REDACTED_IP]', d_val)
            e_val = re.sub(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', '[REDACTED_IP]', e_val)

        return {
            "evidence_id": self.evidence_id,
            "source_test": self.source_test,
            "category": self.category,
            "description": self.description,
            "observed_value": d_val,
            "expected_value": e_val,
            "severity": self.severity,
            "confidence": self.confidence,
            "metadata": self.metadata
        }

@dataclass
class RootCauseCandidate:
    """
    Dataclass representing a potential root cause evaluated and scored by the engine.
    """
    category: IncidentCategory = IncidentCategory.UNKNOWN
    title: str = ""
    confidence: str = "MEDIUM" # HIGH, MEDIUM, LOW
    score: float = 0.0
    supporting_evidence: List[EvidenceItem] = field(default_factory=list)
    contradicting_evidence: List[EvidenceItem] = field(default_factory=list)
    explanation: str = ""
    recommended_actions: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        """Serializes RootCauseCandidate to a JSON-safe dictionary."""
        return {
            "category": self.category.value if isinstance(self.category, IncidentCategory) else str(self.category),
            "title": self.title,
            "confidence": self.confidence,
            "score": round(self.score, 2),
            "supporting_evidence": [e.to_dict(redact_sensitive=redact_sensitive) for e in self.supporting_evidence],
            "contradicting_evidence": [e.to_dict(redact_sensitive=redact_sensitive) for e in self.contradicting_evidence],
            "explanation": self.explanation,
            "recommended_actions": self.recommended_actions
        }

@dataclass
class IncidentAssessment:
    """
    Complete cross-layer incident assessment produced by the correlation engine.
    """
    incident_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    severity: IncidentSeverity = IncidentSeverity.INFO
    title: str = ""
    summary: str = ""
    primary_category: IncidentCategory = IncidentCategory.UNKNOWN
    primary_root_cause: Optional[RootCauseCandidate] = None
    confidence: str = "HIGH"
    health_score: int = 100
    sub_scores: Dict[str, Any] = field(default_factory=dict)
    evidence: List[EvidenceItem] = field(default_factory=list)
    root_cause_candidates: List[RootCauseCandidate] = field(default_factory=list)
    alternative_causes: List[RootCauseCandidate] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    affected_layers: List[str] = field(default_factory=list)
    historical_changes: List[str] = field(default_factory=list)
    timeline_summary: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        """Serializes IncidentAssessment to a JSON-safe dictionary."""
        return {
            "incident_id": self.incident_id,
            "timestamp": self.timestamp,
            "severity": self.severity.value if isinstance(self.severity, IncidentSeverity) else str(self.severity),
            "title": self.title,
            "summary": self.summary,
            "primary_category": self.primary_category.value if isinstance(self.primary_category, IncidentCategory) else str(self.primary_category),
            "primary_root_cause": self.primary_root_cause.to_dict(redact_sensitive=redact_sensitive) if self.primary_root_cause else None,
            "confidence": self.confidence,
            "health_score": self.health_score,
            "sub_scores": self.sub_scores,
            "evidence": [e.to_dict(redact_sensitive=redact_sensitive) for e in self.evidence],
            "root_cause_candidates": [c.to_dict(redact_sensitive=redact_sensitive) for c in self.root_cause_candidates],
            "alternative_causes": [c.to_dict(redact_sensitive=redact_sensitive) for c in self.alternative_causes],
            "recommendations": self.recommendations,
            "affected_layers": self.affected_layers,
            "historical_changes": self.historical_changes,
            "timeline_summary": self.timeline_summary
        }
