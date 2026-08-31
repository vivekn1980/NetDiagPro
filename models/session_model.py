import uuid
import datetime
import platform
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional

from models.result_models import TestResult, TargetInfo
from models.analysis_models import DiagnosticAnalysis, Finding, Recommendation
from models.timeline_model import DiagnosticTimelineEvent, EventType, EventSeverity

class SessionStatus(Enum):
    CREATED = "CREATED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"

@dataclass
class DiagnosticSession:
    """
    Session model tracking diagnostic lifecycle, target, OS details,
    test results, intelligent analysis, health scores, findings, and timeline events.
    """
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: SessionStatus = SessionStatus.CREATED
    created_at: str = field(default_factory=lambda: datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    target_input: str = ""
    target_info: Optional[TargetInfo] = None
    profile: str = "Standard"
    application_name: str = "NetDiagPro"
    application_version: str = "1.0.0"
    hostname: str = ""
    os_info: str = field(default_factory=lambda: f"{platform.system()} {platform.release()} ({platform.architecture()[0]})")
    test_results: List[TestResult] = field(default_factory=list)
    analysis: Optional[DiagnosticAnalysis] = None
    health_scores: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    recommendations: List[Recommendation] = field(default_factory=list)
    timeline_events: List[DiagnosticTimelineEvent] = field(default_factory=list)

    def add_timeline_event(self, event: DiagnosticTimelineEvent):
        """Appends a timeline event to session history."""
        if not event.session_id:
            event.session_id = self.session_id
        self.timeline_events.append(event)

    def start(self):
        self.status = SessionStatus.RUNNING
        self.started_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.add_timeline_event(DiagnosticTimelineEvent(
            session_id=self.session_id,
            event_type=EventType.SESSION_STARTED,
            severity=EventSeverity.INFO,
            message=f"Diagnostic session started for target '{self.target_input}' ({self.profile} Profile)."
        ))

    def complete(self, results: List[TestResult], analysis: Optional[DiagnosticAnalysis] = None):
        self.status = SessionStatus.COMPLETED
        self.completed_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.test_results = results
        self.analysis = analysis
        if analysis:
            self.health_scores = {
                "overall_score": analysis.health_score,
                "overall_status": analysis.overall_status,
                "sub_scores": analysis.sub_scores
            }
            self.findings = analysis.findings
            self.recommendations = analysis.recommendations
        self.add_timeline_event(DiagnosticTimelineEvent(
            session_id=self.session_id,
            event_type=EventType.SESSION_COMPLETED,
            severity=EventSeverity.SUCCESS,
            message=f"Diagnostic session completed. Health Score: {analysis.health_score if analysis else 100}/100."
        ))

    def cancel(self):
        self.status = SessionStatus.CANCELLED
        self.completed_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.add_timeline_event(DiagnosticTimelineEvent(
            session_id=self.session_id,
            event_type=EventType.SESSION_CANCELLED,
            severity=EventSeverity.WARNING,
            message="Diagnostic session cancelled by user."
        ))

    def fail(self, error_msg: str):
        self.status = SessionStatus.FAILED
        self.completed_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.add_timeline_event(DiagnosticTimelineEvent(
            session_id=self.session_id,
            event_type=EventType.SESSION_FAILED,
            severity=EventSeverity.ERROR,
            message=f"Diagnostic session failed: {error_msg}"
        ))

    def to_dict(self, redact_sensitive: bool = True) -> Dict[str, Any]:
        """
        Serializes session model to a structured dictionary.
        Optionally redacts local sensitive data (MACs, private IPs, local usernames, paths).
        """
        res_list = [r.to_dict() for r in self.test_results]
        timeline_list = [e.to_dict() for e in self.timeline_events]
        
        target_dict = {}
        if self.target_info:
            target_dict = {
                "raw_input": self.target_info.raw_input,
                "hostname": self.target_info.hostname,
                "scheme": self.target_info.scheme,
                "port": self.target_info.port,
                "path": self.target_info.path,
                "ip_version": self.target_info.ip_version,
                "is_valid": self.target_info.is_valid,
                "resolved_ips": self.target_info.resolved_ips
            }

        analysis_dict = {}
        if self.analysis:
            analysis_dict = {
                "overall_status": self.analysis.overall_status,
                "health_score": self.analysis.health_score,
                "confidence": self.analysis.confidence.value,
                "analyzed_tests_count": self.analysis.analyzed_tests_count,
                "timestamp": self.analysis.timestamp,
                "sub_scores": self.analysis.sub_scores,
                "primary_finding": self.analysis.primary_finding.title if self.analysis.primary_finding else None,
                "findings_count": len(self.analysis.findings),
                "recommendations_count": len(self.analysis.recommendations)
            }

        session_dict = {
            "session_id": self.session_id,
            "status": self.status.value,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "application_name": self.application_name,
            "application_version": self.application_version,
            "profile": self.profile,
            "target_input": self.target_input,
            "hostname": self.hostname or (self.target_info.hostname if self.target_info else ""),
            "os_info": self.os_info,
            "target": target_dict,
            "health_scores": self.health_scores,
            "analysis": analysis_dict,
            "test_results": res_list,
            "timeline": timeline_list
        }

        if redact_sensitive:
            return self._recursively_redact(session_dict)

        return session_dict

    @staticmethod
    def _recursively_redact(obj: Any) -> Any:
        if isinstance(obj, str):
            val = obj
            val = re.sub(r'(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}', '[REDACTED_MAC]', val)
            val = re.sub(r'\b192\.168\.\d{1,3}\.\d{1,3}\b', '[REDACTED_LOCAL_IP]', val)
            val = re.sub(r'\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '[REDACTED_LOCAL_IP]', val)
            val = re.sub(r'\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b', '[REDACTED_LOCAL_IP]', val)
            val = re.sub(r'[A-Za-z]:\\[Uu]sers\\[^\\]+\\', lambda m: r"C:\Users\[REDACTED_USER]\\", val)
            return val
        elif isinstance(obj, dict):
            return {k: DiagnosticSession._recursively_redact(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [DiagnosticSession._recursively_redact(item) for item in obj]
        return obj
