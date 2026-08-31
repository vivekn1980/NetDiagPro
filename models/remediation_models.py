import uuid
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Dict, Any
from reports.utils.redaction import SensitiveDataRedactor

class RemediationPriority(Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"

@dataclass
class RemediationAction:
    action_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    priority: RemediationPriority = RemediationPriority.P2
    category: str = "GENERAL"
    expected_effect: str = ""
    verification_command: str = ""
    risk: str = "LOW"                      # LOW, MEDIUM, HIGH
    rollback: str = ""
    requires_approval: bool = True
    source_patterns: List[str] = field(default_factory=list)

    def to_dict(self, redact_sensitive: bool = False) -> Dict[str, Any]:
        prio_str = self.priority.value if hasattr(self.priority, "value") else str(self.priority)
        title_val = SensitiveDataRedactor.redact_text(self.title) if redact_sensitive else self.title
        desc_val = SensitiveDataRedactor.redact_text(self.description) if redact_sensitive else self.description
        eff_val = SensitiveDataRedactor.redact_text(self.expected_effect) if redact_sensitive else self.expected_effect
        ver_cmd = SensitiveDataRedactor.redact_text(self.verification_command) if redact_sensitive else self.verification_command

        return {
            "action_id": self.action_id,
            "title": title_val,
            "description": desc_val,
            "priority": prio_str,
            "category": self.category,
            "expected_effect": eff_val,
            "verification_command": ver_cmd,
            "risk": self.risk,
            "rollback": self.rollback,
            "requires_approval": self.requires_approval,
            "source_patterns": list(self.source_patterns)
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RemediationAction":
        prio_val = data.get("priority", "P2")
        try:
            prio = RemediationPriority(prio_val)
        except ValueError:
            prio = RemediationPriority.P2

        return cls(
            action_id=data.get("action_id", str(uuid.uuid4())),
            title=data.get("title", ""),
            description=data.get("description", ""),
            priority=prio,
            category=data.get("category", "GENERAL"),
            expected_effect=data.get("expected_effect", ""),
            verification_command=data.get("verification_command", ""),
            risk=data.get("risk", "LOW"),
            rollback=data.get("rollback", ""),
            requires_approval=data.get("requires_approval", True),
            source_patterns=data.get("source_patterns", [])
        )
