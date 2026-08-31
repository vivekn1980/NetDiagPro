import uuid
import datetime
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Dict, Any, Optional
from reports.utils.redaction import SensitiveDataRedactor

class EvidenceType(Enum):
    DIAGNOSTIC_RESULT = "DIAGNOSTIC_RESULT"
    TIMELINE_EVENT = "TIMELINE_EVENT"
    ROOT_CAUSE = "ROOT_CAUSE"
    HISTORICAL_COMPARISON = "HISTORICAL_COMPARISON"
    MANIFEST = "MANIFEST"
    TLS = "TLS"
    DNS = "DNS"
    HTTP = "HTTP"
    CDN = "CDN"
    WAF = "WAF"
    NETWORK = "NETWORK"
    USER_NOTE = "USER_NOTE"
    VERIFICATION_RESULT = "VERIFICATION_RESULT"

@dataclass
class EvidenceItem:
    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    case_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    evidence_type: EvidenceType = EvidenceType.DIAGNOSTIC_RESULT
    title: str = ""
    description: str = ""
    source: str = "Diagnostic Engine"
    severity: str = "INFO"               # INFO, WARNING, ERROR, CRITICAL
    confidence: str = "HIGH"             # LOW, MEDIUM, HIGH, VERY_HIGH
    content: Dict[str, Any] = field(default_factory=dict)
    is_sensitive: bool = False
    redacted_content: Optional[Dict[str, Any]] = None

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        ev_type_str = self.evidence_type.value if hasattr(self.evidence_type, "value") else str(self.evidence_type)
        cnt = dict(self.content) if isinstance(self.content, dict) else {"data": str(self.content)}

        if redact_sensitive or self.is_sensitive:
            cnt = SensitiveDataRedactor.apply_redaction(cnt)
            desc_red = SensitiveDataRedactor.redact_text(self.description)
            title_red = SensitiveDataRedactor.redact_text(self.title)
        else:
            desc_red = self.description
            title_red = self.title

        return {
            "evidence_id": self.evidence_id,
            "case_id": self.case_id,
            "timestamp": self.timestamp,
            "evidence_type": ev_type_str,
            "title": title_red,
            "description": desc_red,
            "source": self.source,
            "severity": self.severity,
            "confidence": self.confidence,
            "content": cnt,
            "is_sensitive": self.is_sensitive
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceItem":
        ev_type_val = data.get("evidence_type", "DIAGNOSTIC_RESULT")
        try:
            ev_type = EvidenceType(ev_type_val)
        except ValueError:
            ev_type = EvidenceType.DIAGNOSTIC_RESULT

        return cls(
            evidence_id=data.get("evidence_id", str(uuid.uuid4())),
            case_id=data.get("case_id", ""),
            timestamp=data.get("timestamp", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            evidence_type=ev_type,
            title=data.get("title", ""),
            description=data.get("description", ""),
            source=data.get("source", "Diagnostic Engine"),
            severity=data.get("severity", "INFO"),
            confidence=data.get("confidence", "HIGH"),
            content=data.get("content", {}),
            is_sensitive=data.get("is_sensitive", False)
        )
