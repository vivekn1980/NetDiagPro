import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional

class DeltaSeverity(Enum):
    INFO = "INFO"
    IMPROVED = "IMPROVED"
    WARNING = "WARNING"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"
    NEW_FAILURE = "NEW_FAILURE"
    RESOLVED = "RESOLVED"

class DeltaDirection(Enum):
    IMPROVED = "IMPROVED"
    DEGRADED = "DEGRADED"
    UNCHANGED = "UNCHANGED"
    NEW = "NEW"
    RESOLVED = "RESOLVED"

@dataclass
class MetricDelta:
    """
    Represents a comparison delta for a single diagnostic metric.
    """
    metric_name: str
    previous_value: Any
    current_value: Any
    absolute_delta: Optional[float] = None
    percentage_delta: Optional[float] = None
    unit: str = ""
    direction: DeltaDirection = DeltaDirection.UNCHANGED
    severity: DeltaSeverity = DeltaSeverity.INFO
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric_name": self.metric_name,
            "previous_value": self.previous_value,
            "current_value": self.current_value,
            "absolute_delta": round(self.absolute_delta, 2) if isinstance(self.absolute_delta, (int, float)) else None,
            "percentage_delta": round(self.percentage_delta, 1) if isinstance(self.percentage_delta, (int, float)) else None,
            "unit": self.unit,
            "direction": self.direction.value if isinstance(self.direction, DeltaDirection) else str(self.direction),
            "severity": self.severity.value if isinstance(self.severity, DeltaSeverity) else str(self.severity),
            "explanation": self.explanation
        }

@dataclass
class SessionComparison:
    """
    Structure capturing full comparative analysis between current and previous session.
    """
    current_session_id: str = ""
    previous_session_id: str = ""
    target_hostname: str = ""
    current_health_score: int = 100
    previous_health_score: int = 100
    health_score_delta: int = 0
    health_direction: DeltaDirection = DeltaDirection.UNCHANGED
    metric_deltas: List[MetricDelta] = field(default_factory=list)
    new_failures: List[str] = field(default_factory=list)
    resolved_failures: List[str] = field(default_factory=list)
    persistent_failures: List[str] = field(default_factory=list)
    new_warnings: List[str] = field(default_factory=list)
    resolved_warnings: List[str] = field(default_factory=list)
    changed_components: List[str] = field(default_factory=list)
    overall_change_status: str = "UNCHANGED" # "IMPROVED", "UNCHANGED", "DEGRADED", "NOT_COMPARABLE"
    generated_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    summary: str = ""
    recommendations: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "current_session_id": self.current_session_id,
            "previous_session_id": self.previous_session_id,
            "target_hostname": self.target_hostname,
            "current_health_score": self.current_health_score,
            "previous_health_score": self.previous_health_score,
            "health_score_delta": self.health_score_delta,
            "health_direction": self.health_direction.value if isinstance(self.health_direction, DeltaDirection) else str(self.health_direction),
            "metric_deltas": [m.to_dict() for m in self.metric_deltas],
            "new_failures": self.new_failures,
            "resolved_failures": self.resolved_failures,
            "persistent_failures": self.persistent_failures,
            "new_warnings": self.new_warnings,
            "resolved_warnings": self.resolved_warnings,
            "changed_components": self.changed_components,
            "overall_change_status": self.overall_change_status,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "recommendations": self.recommendations
        }
