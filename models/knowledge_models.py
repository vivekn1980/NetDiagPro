import uuid
import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from reports.utils.redaction import SensitiveDataRedactor

@dataclass
class KnowledgePattern:
    pattern_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    updated_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    title: str = "Incident Knowledge Pattern"
    description: str = ""
    category: str = "GENERAL"
    symptoms: List[str] = field(default_factory=list)
    observations: List[str] = field(default_factory=list)
    root_cause: str = ""
    confidence: str = "HIGH"                 # LOW, MEDIUM, HIGH, VERY_HIGH
    severity: str = "MEDIUM"                 # INFO, LOW, MEDIUM, HIGH, CRITICAL
    remediation_steps: List[Dict[str, Any]] = field(default_factory=list)
    verification_steps: List[Dict[str, Any]] = field(default_factory=list)
    success_count: int = 0
    failure_count: int = 0
    source_case_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        title_val = SensitiveDataRedactor.redact_text(self.title) if redact_sensitive else self.title
        desc_val = SensitiveDataRedactor.redact_text(self.description) if redact_sensitive else self.description
        rc_val = SensitiveDataRedactor.redact_text(self.root_cause) if redact_sensitive else self.root_cause
        sympt_val = [SensitiveDataRedactor.redact_text(s) for s in self.symptoms] if redact_sensitive else list(self.symptoms)
        obs_val = [SensitiveDataRedactor.redact_text(o) for o in self.observations] if redact_sensitive else list(self.observations)

        rem_val = SensitiveDataRedactor.apply_redaction(list(self.remediation_steps)) if redact_sensitive else list(self.remediation_steps)
        ver_val = SensitiveDataRedactor.apply_redaction(list(self.verification_steps)) if redact_sensitive else list(self.verification_steps)

        return {
            "pattern_id": self.pattern_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "title": title_val,
            "description": desc_val,
            "category": self.category,
            "symptoms": sympt_val,
            "observations": obs_val,
            "root_cause": rc_val,
            "confidence": self.confidence,
            "severity": self.severity,
            "remediation_steps": rem_val,
            "verification_steps": ver_val,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "source_case_ids": list(self.source_case_ids),
            "tags": list(self.tags),
            "limitations": list(self.limitations),
            "metadata": SensitiveDataRedactor.apply_redaction(dict(self.metadata)) if redact_sensitive else dict(self.metadata)
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "KnowledgePattern":
        return cls(
            pattern_id=data.get("pattern_id", str(uuid.uuid4())),
            created_at=data.get("created_at", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            updated_at=data.get("updated_at", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            title=data.get("title", "Incident Knowledge Pattern"),
            description=data.get("description", ""),
            category=data.get("category", "GENERAL"),
            symptoms=data.get("symptoms", []),
            observations=data.get("observations", []),
            root_cause=data.get("root_cause", ""),
            confidence=data.get("confidence", "HIGH"),
            severity=data.get("severity", "MEDIUM"),
            remediation_steps=data.get("remediation_steps", []),
            verification_steps=data.get("verification_steps", []),
            success_count=data.get("success_count", 0),
            failure_count=data.get("failure_count", 0),
            source_case_ids=data.get("source_case_ids", []),
            tags=data.get("tags", []),
            limitations=data.get("limitations", []),
            metadata=data.get("metadata", {})
        )
