import json
from enum import Enum
from dataclasses import is_dataclass, asdict
from typing import Dict, Any
from reports.report_data import ReportData

class CustomReportJSONEncoder(json.JSONEncoder):
    """
    JSON encoder that serializes Enums, dataclasses, and custom objects safely.
    """
    def default(self, obj):
        if isinstance(obj, Enum):
            return obj.value
        if is_dataclass(obj):
            return asdict(obj)
        if hasattr(obj, "to_dict"):
            return obj.to_dict()
        if hasattr(obj, "__dict__"):
            return obj.__dict__
        return str(obj)

class JSONReportGenerator:
    """
    Generates a structured machine-readable JSON report.
    """

    @staticmethod
    def generate(report_data: ReportData) -> str:
        dict_repr = {
            "report_schema_version": report_data.metadata.report_schema_version,
            "metadata": {
                "application": report_data.metadata.application_name,
                "application_version": report_data.metadata.application_version,
                "report_id": report_data.metadata.report_id,
                "generated_at": report_data.metadata.generated_timestamp,
                "redacted_sensitive_data": not report_data.metadata.include_sensitive_data
            },
            "target": report_data.target,
            "analysis": report_data.analysis,
            "incident_assessment": report_data.incident_assessment,
            "root_cause_intelligence": report_data.root_cause_intelligence,
            "incident_investigation": report_data.incident_investigation,
            "knowledge_recommendations": getattr(report_data, "knowledge_recommendations", []),
            "similar_incidents": getattr(report_data, "similar_incidents", []),
            "historical_comparison": report_data.historical_comparison,
            "timeline": report_data.timeline,
            "tests": report_data.test_results
        }

        return json.dumps(dict_repr, indent=2, ensure_ascii=False, cls=CustomReportJSONEncoder)

