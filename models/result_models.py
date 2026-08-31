from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional
import datetime

class TestStatus(Enum):
    PASS = "PASS"
    WARNING = "WARNING"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"

@dataclass
class TestResult:
    """
    Standardized result model for all diagnostic test executions.
    """
    test_name: str
    status: TestStatus
    start_time: str = ""
    end_time: str = ""
    duration: float = 0.0  # seconds
    command: str = ""
    exit_code: int = 0
    raw_output: str = ""
    error_output: str = ""
    summary: str = ""
    warnings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert result model to dictionary representation."""
        return {
            "test_name": self.test_name,
            "status": self.status.value,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration": round(self.duration, 3),
            "command": self.command,
            "exit_code": self.exit_code,
            "raw_output": self.raw_output,
            "error_output": self.error_output,
            "summary": self.summary,
            "warnings": self.warnings,
            "recommendations": self.recommendations,
            "metrics": self.metrics,
        }

@dataclass
class TargetInfo:
    """
    Parsed and normalized target information.
    """
    raw_input: str
    hostname: str = ""
    scheme: str = ""
    port: int = 80
    path: str = "/"
    ip_version: Optional[int] = None  # 4 or 6 if IP address, None if domain
    is_valid: bool = False
    error_message: str = ""
    resolved_ips: List[str] = field(default_factory=list)
