from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class ReportMetadata:
    report_schema_version: str = "1.0"
    application_name: str = "NetDiagPro"
    application_version: str = "1.0.0"
    report_id: str = ""                # UUID4 collision-resistant ID
    generated_timestamp: str = ""
    include_sensitive_data: bool = False

@dataclass
class ReportData:
    """
    Single normalized source of truth for HTML, PDF, and JSON reports.
    """
    metadata: ReportMetadata
    target: Dict[str, Any]             # Serialized TargetInfo
    analysis: Dict[str, Any]           # Serialized DiagnosticAnalysis
    test_results: List[Dict[str, Any]] # Serialized List of TestResult objects
    timeline: List[Dict[str, Any]] = field(default_factory=list) # Serialized timeline events
    historical_comparison: Optional[Dict[str, Any]] = None # Serialized SessionComparison structure
    incident_assessment: Optional[Dict[str, Any]] = None   # Serialized IncidentAssessment structure
    root_cause_intelligence: Optional[Dict[str, Any]] = None # Serialized RootCauseIntelligence structure
    incident_investigation: Optional[Dict[str, Any]] = None # Serialized IncidentInvestigation structure
    knowledge_recommendations: List[Dict[str, Any]] = field(default_factory=list) # Serialized RemediationAction list
    similar_incidents: List[Dict[str, Any]] = field(default_factory=list) # Serialized SimilarityMatch list

