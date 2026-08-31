import os
import uuid
import datetime
from typing import List, Dict, Any, Tuple, Optional
from models.result_models import TestResult, TargetInfo
from models.analysis_models import DiagnosticAnalysis
from reports.report_data import ReportData, ReportMetadata
from reports.utils.filename_sanitizer import FilenameSanitizer
from reports.utils.redaction import SensitiveDataRedactor
from reports.html_report import HTMLReportGenerator
from reports.pdf_report import PDFReportGenerator
from reports.json_report import JSONReportGenerator
from utils.logger import logger

class ReportManager:
    """
    Orchestrates Phase 3-6 report generation with independent format error isolation,
    sensitive data redaction, filename sanitization, timeline integration, historical delta comparison,
    incident assessment correlation, root-cause intelligence, incident investigation workspace, and UUID collision-resistant IDs.
    """

    @staticmethod
    def generate_all_reports(
        target_info: TargetInfo,
        analysis: DiagnosticAnalysis,
        results: List[TestResult],
        include_sensitive_data: bool = False,
        output_dir: str = "",
        timeline: Optional[List[Dict[str, Any]]] = None,
        historical_comparison: Optional[Dict[str, Any]] = None,
        incident_assessment: Optional[Dict[str, Any]] = None,
        root_cause_intelligence: Optional[Dict[str, Any]] = None,
        incident_investigation: Optional[Dict[str, Any]] = None,
        knowledge_recommendations: Optional[List[Dict[str, Any]]] = None,
        similar_incidents: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Tuple[bool, str]]:

        """
        Generates HTML, PDF, and JSON reports independently.

        Returns:
            Dict mapping format key ('html', 'pdf', 'json') to Tuple (success_bool, filepath_or_error_msg)
        """
        # Determine output directory
        if not output_dir:
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            output_dir = os.path.join(project_root, "reports_output")

        os.makedirs(output_dir, exist_ok=True)

        # Generate collision-resistant Report ID
        now_dt = datetime.datetime.now()
        ts_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        ts_file_str = now_dt.strftime("%Y-%m-%d_%H-%M-%S")
        report_id = f"NDP-{now_dt.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"

        meta = ReportMetadata(
            report_schema_version="1.0",
            application_name="NetDiagPro",
            application_version="1.0.0",
            report_id=report_id,
            generated_timestamp=ts_str,
            include_sensitive_data=include_sensitive_data
        )

        # Serialize target, analysis, and test_results to dicts
        target_dict = {
            "raw_input": target_info.raw_input,
            "hostname": target_info.hostname,
            "scheme": target_info.scheme,
            "port": target_info.port,
            "path": target_info.path,
            "ip_version": target_info.ip_version
        }

        # Serialized Analysis
        pf_dict = None
        if analysis.primary_finding:
            pf_dict = {
                "title": analysis.primary_finding.title,
                "severity": analysis.primary_finding.severity.value,
                "category": analysis.primary_finding.category.value,
                "inference": {
                    "statement": analysis.primary_finding.inference.statement,
                    "confidence": analysis.primary_finding.inference.confidence.value
                },
                "possible_causes": analysis.primary_finding.possible_causes
            }

        recs_list = []
        for r in analysis.recommendations:
            recs_list.append({
                "priority": r.priority.value,
                "action": r.action,
                "reason": r.reason,
                "evidence": r.evidence
            })

        analysis_dict = {
            "overall_status": analysis.overall_status,
            "health_score": analysis.health_score,
            "confidence": analysis.confidence.value,
            "primary_finding": pf_dict,
            "root_cause_categories": [rc.value for rc in analysis.root_cause_categories],
            "recommendations": recs_list
        }

        # Serialize TestResult[]
        serialized_tests = [r.to_dict() for r in results]
        timeline_list = timeline if timeline is not None else []

        # Apply Redaction if sensitive data is excluded
        if not include_sensitive_data:
            serialized_tests = SensitiveDataRedactor.apply_redaction(serialized_tests, target_info.hostname)
            timeline_list = SensitiveDataRedactor.apply_redaction(timeline_list, target_info.hostname)
            if historical_comparison:
                historical_comparison = SensitiveDataRedactor.apply_redaction(historical_comparison, target_info.hostname)
            if incident_assessment:
                incident_assessment = SensitiveDataRedactor.apply_redaction(incident_assessment, target_info.hostname)
            if root_cause_intelligence:
                root_cause_intelligence = SensitiveDataRedactor.apply_redaction(root_cause_intelligence, target_info.hostname)
            if incident_investigation:
                incident_investigation = SensitiveDataRedactor.apply_redaction(incident_investigation, target_info.hostname)
            if knowledge_recommendations:
                knowledge_recommendations = SensitiveDataRedactor.apply_redaction(knowledge_recommendations, target_info.hostname)
            if similar_incidents:
                similar_incidents = SensitiveDataRedactor.apply_redaction(similar_incidents, target_info.hostname)

        # Construct single source of truth ReportData
        report_data = ReportData(
            metadata=meta,
            target=target_dict,
            analysis=analysis_dict,
            test_results=serialized_tests,
            timeline=timeline_list,
            historical_comparison=historical_comparison,
            incident_assessment=incident_assessment,
            root_cause_intelligence=root_cause_intelligence,
            incident_investigation=incident_investigation,
            knowledge_recommendations=knowledge_recommendations or [],
            similar_incidents=similar_incidents or []
        )


        output_status: Dict[str, Tuple[bool, str]] = {}

        # 1. HTML Report Generation
        try:
            html_filename = FilenameSanitizer.sanitize_filename(target_info.hostname, ts_file_str, "html")
            html_path = FilenameSanitizer.get_safe_filepath(output_dir, html_filename)
            html_content = HTMLReportGenerator.generate(report_data)
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            output_status["html"] = (True, html_path)
            logger.info(f"HTML report successfully generated at: {html_path}")
        except Exception as e:
            logger.error(f"HTML report generation failed: {e}", exc_info=True)
            output_status["html"] = (False, f"HTML generation error: {str(e)}")

        # 2. JSON Report Generation
        try:
            json_filename = FilenameSanitizer.sanitize_filename(target_info.hostname, ts_file_str, "json")
            json_path = FilenameSanitizer.get_safe_filepath(output_dir, json_filename)
            json_content = JSONReportGenerator.generate(report_data)
            with open(json_path, "w", encoding="utf-8") as f:
                f.write(json_content)
            output_status["json"] = (True, json_path)
            logger.info(f"JSON report successfully generated at: {json_path}")
        except Exception as e:
            logger.error(f"JSON report generation failed: {e}", exc_info=True)
            output_status["json"] = (False, f"JSON generation error: {str(e)}")

        # 3. PDF Report Generation (ReportLab)
        try:
            pdf_filename = FilenameSanitizer.sanitize_filename(target_info.hostname, ts_file_str, "pdf")
            pdf_path = FilenameSanitizer.get_safe_filepath(output_dir, pdf_filename)
            PDFReportGenerator.generate(report_data, pdf_path)
            output_status["pdf"] = (True, pdf_path)
            logger.info(f"PDF report successfully generated at: {pdf_path}")
        except Exception as e:
            logger.error(f"PDF report generation failed: {e}", exc_info=True)
            output_status["pdf"] = (False, f"PDF generation error: {str(e)}")

        return output_status
