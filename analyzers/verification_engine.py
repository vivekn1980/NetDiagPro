import datetime
from typing import List, Dict, Any, Optional

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison
from models.investigation_models import IncidentInvestigation, InvestigationState

class BeforeAfterVerificationEngine:
    """
    Compares original pre-remediation incident diagnostic telemetry with post-remediation diagnostic telemetry.
    Determines whether the root-cause hypothesis is empirically CONFIRMED or REFUTED.
    """

    @staticmethod
    def verify_remediation(
        investigation: IncidentInvestigation,
        post_results: List[TestResult],
        post_analysis: Optional[DiagnosticAnalysis] = None,
        post_comparison: Optional[SessionComparison] = None
    ) -> Dict[str, Any]:
        prev_prc = investigation.primary_root_cause
        prev_title = prev_prc.get("title", "Initial Incident") if isinstance(prev_prc, dict) else str(prev_prc)
        prev_category = prev_prc.get("category", "GENERAL") if isinstance(prev_prc, dict) else "GENERAL"

        # Calculate Post-Remediation Status
        post_score = post_analysis.health_score if post_analysis else 100
        post_status = post_analysis.overall_status if post_analysis else "HEALTHY"

        # Check Failed Tests in Post-Remediation Suite
        failed_tests = [r for r in post_results if r.status in [TestStatus.FAILED, TestStatus.WARNING]]
        passed_tests = [r for r in post_results if r.status == TestStatus.PASS]

        verification_findings: List[str] = []
        is_confirmed = False

        # Evaluation criteria
        if post_score >= 85 and len(failed_tests) == 0:
            is_confirmed = True
            verification_findings.append(f"✓ Post-remediation health score normalized to {post_score}/100 ({post_status}).")
            verification_findings.append("✓ All diagnostic test modules passed cleanly.")
            verification_findings.append(f"✓ Original root-cause hypothesis '{prev_title}' confirmed resolved.")

        elif post_comparison and post_comparison.overall_change_status == "IMPROVED":
            is_confirmed = True
            delta_val = post_comparison.health_score_delta
            verification_findings.append(f"✓ Diagnostic health score improved by {delta_val:+} points (Now {post_score}/100).")
            for m_delta in post_comparison.metric_deltas:
                if m_delta.direction.value == "IMPROVED":
                    verification_findings.append(f"✓ Normalized {m_delta.metric_name}: Previous {m_delta.previous_value} → Current {m_delta.current_value}.")
            verification_findings.append(f"✓ Root-cause hypothesis '{prev_title}' supported by performance improvement.")

        else:
            is_confirmed = False
            verification_findings.append(f"✖ Post-remediation health score remains degraded ({post_score}/100).")
            if failed_tests:
                for ft in failed_tests:
                    verification_findings.append(f"✖ Failing test module persists: {ft.test_name} ({ft.summary}).")
            verification_findings.append(f"✖ Root-cause hypothesis '{prev_title}' refuted or incomplete.")

        ver_status = "VERIFIED" if is_confirmed else "REFUTED"

        # Update Investigation Object
        investigation.verification_status = ver_status
        investigation.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        note_msg = f"Verification check completed: Hypothesis {ver_status}. " + " ".join(verification_findings)
        investigation.notes.append(note_msg)

        # Transition state if allowed
        if is_confirmed and investigation.state in [InvestigationState.VERIFICATION_REQUIRED, InvestigationState.REMEDIATION_IN_PROGRESS]:
            investigation.state = InvestigationState.VERIFIED

        return {
            "investigation_id": investigation.investigation_id,
            "verification_status": ver_status,
            "is_confirmed": is_confirmed,
            "post_health_score": post_score,
            "post_overall_status": post_status,
            "findings": verification_findings,
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

    @staticmethod
    def update_pattern_feedback(pattern_id: str, is_effective: bool, knowledge_repo: Any) -> bool:
        """
        Sub-Phase 6J Entry Point for updating knowledge pattern success/failure feedback counts.
        """
        pattern = knowledge_repo.load_pattern(pattern_id)
        if not pattern:
            return False

        if is_effective:
            pattern.success_count += 1
        else:
            pattern.failure_count += 1

        pattern.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return knowledge_repo.save_pattern(pattern)

