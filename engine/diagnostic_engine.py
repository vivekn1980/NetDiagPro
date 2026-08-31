import datetime
import time
import threading
from typing import List, Optional, Callable, Dict, Any
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis
from models.session_model import DiagnosticSession
from models.timeline_model import DiagnosticTimelineEvent, EventType, EventSeverity
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment, IncidentSeverity
from engine.session_repository import SessionRepository
from engine.case_repository import CaseRepository
from engine.knowledge_repository import KnowledgeRepository
from analyzers.session_comparator import SessionComparator
from analyzers.incident_correlation_engine import IncidentCorrelationEngine
from utils.target_validator import TargetValidator
from utils.logger import logger



from tests.dns_test import DNSTest
from tests.ping_test import PingTest
from tests.tcp_test import TCPTest
from tests.http_test import HTTPTest
from tests.traceroute_test import TracerouteTest
from tests.pathping_test import PathPingTest
from tests.network_config_test import NetworkConfigTest

# Phase 4 Advanced Diagnostic Tests
from tests.dns_advanced_test import AdvancedDNSTest
from tests.tcp_services_test import TCPServicesTest
from tests.tls_analyzer_test import TLSAnalyzerTest
from tests.http_advanced_test import AdvancedHTTPTest
from tests.mtu_test import MTUTest
from tests.route_quality_test import RouteQualityTest
from tests.proxy_detector_test import ProxyDetectorTest

# Phase 5 & 6 Diagnostic Modules
from diagnostics.cdn_detector import CDNDetectorTest
from diagnostics.cache_analyzer import CacheAnalyzerTest
from diagnostics.waf_detector import WAFDetectorTest
from diagnostics.ddos_symptom_analyzer import DDoSSymptomTest
from diagnostics.ott_manifest_test import OTTManifestTest
from diagnostics.ott_segment_sampler import OTTSegmentSamplerTest
from diagnostics.dns_deep_test import DNSDeepTest
from tests.curl_http_test import CurlHTTPTest

from analyzers.result_analyzer import ResultAnalyzer


class DiagnosticEngine:
    """
    Orchestrates execution of the NetDiagPro diagnostic test suite
    with Diagnostic Profile routing, cooperative cancellation support, live timeline event generation,
    Phase 2-6 intelligent analysis, Historical Session Delta Analysis, Sub-Phase 6E Deep DNS Diagnostics,
    and Sub-Phase 6F Cross-Layer Incident Correlation & Root-Cause Intelligence.
    """
    def __init__(self):
        self.analyzer = ResultAnalyzer()
        self.session_repo = SessionRepository()
        self.case_repo = CaseRepository()
        self.knowledge_repo = KnowledgeRepository()



    def create_session(self, target_input: str, profile: str = "Standard") -> DiagnosticSession:
        """
        Creates and returns a new initialized DiagnosticSession with UUID4 session_id.
        """
        target_info = TargetValidator.validate_and_normalize(target_input) if target_input else None
        session = DiagnosticSession(
            target_input=target_input,
            target_info=target_info,
            hostname=target_info.hostname if target_info else "",
            profile=profile
        )
        return session

    def run_diagnostic(
        self,
        target_input: str,
        progress_callback: Optional[Callable[[str, Optional[TestResult]], None]] = None,
        profile: str = "Standard",
        custom_tests: Optional[Dict[str, bool]] = None,
        cancel_event: Optional[threading.Event] = None,
        event_callback: Optional[Callable[[DiagnosticTimelineEvent], None]] = None
    ) -> List[TestResult]:
        """
        Executes diagnostic workflow against a target input based on selected Profile,
        respecting thread-safe cancellation requests and emitting live timeline events.
        """
        def emit_event(event: DiagnosticTimelineEvent):
            if event_callback:
                event_callback(event)

        logger.info(f"--- Diagnostic Run Initiated for target: '{target_input}' (Profile: {profile}) ---")
        results: List[TestResult] = []

        emit_event(DiagnosticTimelineEvent(
            event_type=EventType.SESSION_STARTED,
            severity=EventSeverity.INFO,
            message=f"Initiating diagnostic run for target '{target_input}' ({profile} Profile)."
        ))

        # Step 1: Target Validation
        if progress_callback:
            progress_callback("Target Validation", None)
        emit_event(DiagnosticTimelineEvent(
            event_type=EventType.TEST_STARTED,
            severity=EventSeverity.INFO,
            test_name="Target Validation",
            message="Validating target syntax and network address normalization..."
        ))

        val_start_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        val_start = time.time()
        target_info = TargetValidator.validate_and_normalize(target_input)
        val_duration = time.time() - val_start

        if not target_info.is_valid:
            target_val_result = TestResult(
                test_name="Target Validation",
                status=TestStatus.FAILED,
                start_time=val_start_time,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=val_duration,
                command=f"validate('{target_input}')",
                exit_code=1,
                raw_output=f"Validation error: {target_info.error_message}",
                error_output=target_info.error_message,
                summary=f"Invalid Target: {target_info.error_message}",
                warnings=["Target failed validation requirements."],
                recommendations=["Please enter a valid IP address, domain name, or HTTP/HTTPS URL."]
            )
            results.append(target_val_result)
            if progress_callback:
                progress_callback("Target Validation", target_val_result)
            emit_event(DiagnosticTimelineEvent(
                event_type=EventType.TEST_FAILED,
                severity=EventSeverity.ERROR,
                test_name="Target Validation",
                message=f"Target validation failed: {target_info.error_message}",
                duration=val_duration,
                status="FAILED"
            ))
            logger.warning(f"Target validation failed for input '{target_input}': {target_info.error_message}")
            return results

        # Successful validation result
        target_val_result = TestResult(
            test_name="Target Validation",
            status=TestStatus.PASS,
            start_time=val_start_time,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=val_duration,
            command=f"validate('{target_input}')",
            exit_code=0,
            raw_output=f"Target: {target_info.hostname}\nScheme: {target_info.scheme}\nPort: {target_info.port}\nPath: {target_info.path}\nIP Version: {target_info.ip_version or 'Domain'}",
            summary=f"Valid Target: {target_info.hostname} ({'IP' if target_info.ip_version else 'Domain'})",
            metrics={
                "hostname": target_info.hostname,
                "scheme": target_info.scheme,
                "port": target_info.port,
                "path": target_info.path,
                "ip_version": target_info.ip_version
            }
        )
        results.append(target_val_result)
        if progress_callback:
            progress_callback("Target Validation", target_val_result)
        emit_event(DiagnosticTimelineEvent(
            event_type=EventType.TEST_COMPLETED,
            severity=EventSeverity.SUCCESS,
            test_name="Target Validation",
            message=f"Target '{target_info.hostname}' validated successfully.",
            duration=val_duration,
            status="PASS"
        ))

        # Build execution suite according to Profile
        suite = [
            DNSTest(),
            PingTest(count=4),
            TCPTest(),
            HTTPTest()
        ]

        if profile in ["Standard", "Advanced"]:
            suite.extend([
                TracerouteTest(max_hops=30),
                PathPingTest(),
                NetworkConfigTest()
            ])

        if profile == "Advanced":
            suite.extend([
                DNSDeepTest(enable_resolver_comparison=True),
                TCPServicesTest(),
                TLSAnalyzerTest(port=target_info.port if target_info.port else 443),
                AdvancedHTTPTest(use_ssl=(target_info.scheme == "https" or target_info.port == 443)),
                CurlHTTPTest(),
                MTUTest(),
                RouteQualityTest(),
                ProxyDetectorTest(),
                CDNDetectorTest(),
                CacheAnalyzerTest(),
                WAFDetectorTest()
            ])

        elif profile in ["WEB/CDN", "Web/CDN"]:
            suite.extend([
                DNSDeepTest(enable_resolver_comparison=True),
                AdvancedHTTPTest(use_ssl=(target_info.scheme == "https" or target_info.port == 443)),
                CurlHTTPTest(),
                CDNDetectorTest(),
                CacheAnalyzerTest(),
                RouteQualityTest()
            ])

        elif profile == "OTT":
            suite.extend([
                DNSDeepTest(enable_resolver_comparison=True),
                CDNDetectorTest(),
                OTTManifestTest(),
                OTTSegmentSamplerTest(enable_sampling=custom_tests.get("segment_sampling", False) if custom_tests else False)
            ])

        elif profile == "SECURITY":
            suite.extend([
                DNSDeepTest(enable_resolver_comparison=True),
                TLSAnalyzerTest(port=target_info.port if target_info.port else 443),
                AdvancedHTTPTest(use_ssl=(target_info.scheme == "https" or target_info.port == 443)),
                CurlHTTPTest(),
                WAFDetectorTest(),
                DDoSSymptomTest(),
                ProxyDetectorTest()
            ])

        elif profile == "Custom" and custom_tests:
            if custom_tests.get("deep_dns") or custom_tests.get("dns_resolver_comparison"):
                suite.append(DNSDeepTest(enable_resolver_comparison=custom_tests.get("dns_resolver_comparison", True)))
            elif custom_tests.get("dns_advanced"):
                suite.append(AdvancedDNSTest())

            if custom_tests.get("tcp_services"):
                suite.append(TCPServicesTest())
            if custom_tests.get("tls_security"):
                suite.append(TLSAnalyzerTest(port=target_info.port if target_info.port else 443))
            if custom_tests.get("advanced_http"):
                suite.append(AdvancedHTTPTest(use_ssl=(target_info.scheme == "https" or target_info.port == 443)))
            if custom_tests.get("curl_http"):
                suite.append(CurlHTTPTest())

            if custom_tests.get("mtu"):
                suite.append(MTUTest())
            if custom_tests.get("route_quality"):
                suite.append(RouteQualityTest())
            if custom_tests.get("proxy"):
                suite.append(ProxyDetectorTest())
            if custom_tests.get("cdn_detection"):
                suite.append(CDNDetectorTest())
            if custom_tests.get("cache_analysis"):
                suite.append(CacheAnalyzerTest())
            if custom_tests.get("waf_indicators"):
                suite.append(WAFDetectorTest())
            if custom_tests.get("ott_manifest"):
                suite.append(OTTManifestTest())
            if custom_tests.get("segment_sampling"):
                suite.append(OTTSegmentSamplerTest(enable_sampling=True))

        for test in suite:
            test_name = test.name

            # Check if cancellation requested prior to launching test
            if cancel_event and cancel_event.is_set():
                logger.warning(f"Skipping test '{test_name}' due to cancellation request.")
                cancelled_res = TestResult(
                    test_name=test_name,
                    status=TestStatus.SKIPPED,
                    start_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    duration=0.0,
                    summary="Diagnostic cancelled by user.",
                    raw_output="Test execution skipped due to user cancellation request.",
                    warnings=["Diagnostic cancelled by user."]
                )
                results.append(cancelled_res)
                if progress_callback:
                    progress_callback(test_name, cancelled_res)
                emit_event(DiagnosticTimelineEvent(
                    event_type=EventType.TEST_SKIPPED,
                    severity=EventSeverity.WARNING,
                    test_name=test_name,
                    message=f"Test '{test_name}' skipped due to user cancellation request.",
                    status="SKIPPED"
                ))
                continue

            logger.info(f"Running diagnostic step: {test_name}")
            if progress_callback:
                progress_callback(test_name, None)
            emit_event(DiagnosticTimelineEvent(
                event_type=EventType.TEST_STARTED if test_name != "Deep DNS Diagnostics" else EventType.DEEP_DNS_STARTED,
                severity=EventSeverity.INFO,
                test_name=test_name,
                message=f"Running test module '{test_name}'..."
            ))

            try:
                if isinstance(test, DDoSSymptomTest):
                    result = test.execute(target_info, previous_results=results)
                else:
                    try:
                        result = test.execute(target_info, cancel_event=cancel_event)
                    except TypeError:
                        result = test.execute(target_info)
            except Exception as e:
                logger.error(f"Unhandled exception in test '{test_name}': {e}", exc_info=True)
                result = TestResult(
                    test_name=test_name,
                    status=TestStatus.FAILED,
                    start_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    duration=0.0,
                    summary=f"Test encountered unexpected internal error: {str(e)}",
                    error_output=str(e),
                    warnings=[f"Unhandled exception in {test_name}"]
                )

            # If cancellation occurred during execution
            if cancel_event and cancel_event.is_set() and result.exit_code == 130:
                result.status = TestStatus.SKIPPED
                result.summary = "Diagnostic cancelled by user."

            results.append(result)
            if progress_callback:
                progress_callback(test_name, result)

            # Emit timeline completion event based on result status
            evt_type = EventType.TEST_COMPLETED if test_name != "Deep DNS Diagnostics" else EventType.DEEP_DNS_COMPLETED
            evt_sev = EventSeverity.SUCCESS
            if result.status == TestStatus.WARNING:
                evt_type = EventType.WARNING
                evt_sev = EventSeverity.WARNING
            elif result.status == TestStatus.FAILED:
                evt_type = EventType.TEST_FAILED
                evt_sev = EventSeverity.ERROR
            elif result.status == TestStatus.SKIPPED:
                evt_type = EventType.TEST_SKIPPED
                evt_sev = EventSeverity.WARNING

            emit_event(DiagnosticTimelineEvent(
                event_type=evt_type,
                severity=evt_sev,
                test_name=test_name,
                message=result.summary,
                duration=result.duration,
                status=result.status.value
            ))

        logger.info(f"--- Diagnostic Run Completed ({len(results)} tests executed) ---")
        return results

    def analyze_results(self, results: List[TestResult]) -> DiagnosticAnalysis:
        """
        Runs Phase 2-6 analysis engine over collected results.
        """
        return self.analyzer.analyze(results)

    def analyze_incident(
        self,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        timeline_events: Optional[List[DiagnosticTimelineEvent]] = None,
        event_callback: Optional[Callable[[DiagnosticTimelineEvent], None]] = None
    ) -> IncidentAssessment:
        """
        Sub-Phase 6F Cross-Layer Incident Correlation Engine integration.
        Generates IncidentAssessment and emits timeline events.
        """
        def emit_event(evt: DiagnosticTimelineEvent):
            if event_callback:
                event_callback(evt)

        emit_event(DiagnosticTimelineEvent(
            event_type=EventType.INCIDENT_ANALYSIS_STARTED,
            severity=EventSeverity.INFO,
            message="Initiating cross-layer incident correlation engine..."
        ))

        corr_engine = IncidentCorrelationEngine()
        assessment = corr_engine.analyze_incident(results, analysis, historical_comparison, timeline_events)

        if assessment.primary_root_cause:
            emit_event(DiagnosticTimelineEvent(
                event_type=EventType.ROOT_CAUSE_IDENTIFIED,
                severity=EventSeverity.WARNING if assessment.severity != IncidentSeverity.INFO else EventSeverity.SUCCESS,
                message=f"Root Cause Identified: {assessment.title} (Confidence: {assessment.confidence})"
            ))

        emit_event(DiagnosticTimelineEvent(
            event_type=EventType.INCIDENT_ANALYSIS_COMPLETED,
            severity=EventSeverity.SUCCESS,
            message=f"Incident correlation assessment completed ({len(assessment.root_cause_candidates)} candidates ranked)."
        ))

        return assessment

    def compare_historical_session(
        self,
        current_session: DiagnosticSession,
        event_callback: Optional[Callable[[DiagnosticTimelineEvent], None]] = None
    ) -> Optional[SessionComparison]:
        """
        Loads previous session snapshot for target, executes SessionComparator,
        emits timeline events, and saves current session snapshot to SessionRepository.
        """
        def emit_event(evt: DiagnosticTimelineEvent):
            if event_callback:
                event_callback(evt)

        try:
            target_host = current_session.hostname or (current_session.target_info.hostname if current_session.target_info else current_session.target_input)
            if not target_host:
                return None

            emit_event(DiagnosticTimelineEvent(
                session_id=current_session.session_id,
                event_type=EventType.HISTORICAL_COMPARISON_STARTED,
                severity=EventSeverity.INFO,
                message=f"Initiating historical session comparison for target '{target_host}'..."
            ))

            prev_session_dict = SessionRepository.load_previous_session(target_host, current_session_id=current_session.session_id)

            if not prev_session_dict:
                logger.info(f"No previous historical session found for target '{target_host}'.")
                emit_event(DiagnosticTimelineEvent(
                    session_id=current_session.session_id,
                    event_type=EventType.HISTORICAL_COMPARISON_COMPLETED,
                    severity=EventSeverity.INFO,
                    message="Historical comparison completed: No previous comparable session available."
                ))
                SessionRepository.save_session(current_session)
                return None

            comparator = SessionComparator()
            comparison = comparator.compare(current_session, prev_session_dict)

            # Emit timeline events for shifts
            if comparison.overall_change_status == "DEGRADED":
                emit_event(DiagnosticTimelineEvent(
                    session_id=current_session.session_id,
                    event_type=EventType.HISTORICAL_CHANGE_DETECTED,
                    severity=EventSeverity.WARNING,
                    message=f"Historical Change Detected: {comparison.summary}"
                ))
            elif comparison.overall_change_status == "IMPROVED":
                emit_event(DiagnosticTimelineEvent(
                    session_id=current_session.session_id,
                    event_type=EventType.HISTORICAL_CHANGE_DETECTED,
                    severity=EventSeverity.SUCCESS,
                    message=f"Historical Shift: {comparison.summary}"
                ))

            emit_event(DiagnosticTimelineEvent(
                session_id=current_session.session_id,
                event_type=EventType.HISTORICAL_COMPARISON_COMPLETED,
                severity=EventSeverity.SUCCESS if comparison.overall_change_status != "DEGRADED" else EventSeverity.WARNING,
                message=f"Historical comparison completed vs Session {comparison.previous_session_id[:8]}."
            ))

            SessionRepository.save_session(current_session)
            return comparison

        except Exception as e:
            logger.warning(f"Error executing historical comparison: {e}")
            try:
                SessionRepository.save_session(current_session)
            except Exception:
                pass
            return None

    def analyze_root_cause_intelligence(
        self,
        assessment: Optional[Any],
        analysis: Optional[DiagnosticAnalysis],
        results: List[TestResult],
        historical_comparison: Optional[SessionComparison] = None,
        timeline_events: Optional[List[Any]] = None,
        event_callback: Optional[Callable[[DiagnosticTimelineEvent], None]] = None
    ) -> Any:
        """
        Sub-Phase 6G Entry Point for Advanced Root-Cause & Explainable Incident Intelligence.
        """
        from analyzers.root_cause_intelligence import RootCauseIntelligenceEngine
        rci_engine = RootCauseIntelligenceEngine()
        return rci_engine.analyze(
            assessment=assessment,
            analysis=analysis,
            results=results,
            historical_comparison=historical_comparison,
            timeline_events=timeline_events,
            event_callback=event_callback
        )

    def create_incident_investigation(
        self,
        session_id: str,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        incident: Optional[Any] = None,
        rci: Optional[Any] = None
    ) -> Any:
        """
        Sub-Phase 6H Entry Point for creating an interactive Production Incident Investigation.
        """
        from analyzers.investigation_engine import InvestigationDecisionEngine
        return InvestigationDecisionEngine.create_investigation(
            session_id=session_id,
            results=results,
            analysis=analysis,
            historical_comparison=historical_comparison,
            incident=incident,
            rci=rci
        )

    def advance_investigation(self, investigation: Any, target_state: Any, reason: str = "") -> bool:
        """
        Sub-Phase 6H Entry Point for transitioning investigation state.
        """
        from analyzers.investigation_engine import InvestigationDecisionEngine
        return InvestigationDecisionEngine.transition_state(investigation, target_state, reason)

    def verify_investigation(
        self,
        investigation: Any,
        post_results: List[TestResult],
        post_analysis: Optional[DiagnosticAnalysis] = None,
        post_comparison: Optional[SessionComparison] = None
    ) -> Dict[str, Any]:
        """
        Sub-Phase 6H Entry Point for verifying remediation post-diagnostic session.
        """
        from analyzers.verification_engine import BeforeAfterVerificationEngine
        return BeforeAfterVerificationEngine.verify_remediation(
            investigation=investigation,
            post_results=post_results,
            post_analysis=post_analysis,
            post_comparison=post_comparison
        )

    # Sub-Phase 6I Case Management Entry Points
    def create_incident_case(
        self,
        title: str = "Production Incident Case",
        target: str = "",
        session_id: str = "",
        severity: str = "MEDIUM",
        category: str = "GENERAL",
        owner: str = "L1/L2 Incident Engineer"
    ):
        return self.case_repo.create_case(
            title=title,
            target=target,
            session_id=session_id,
            severity=severity,
            category=category,
            owner=owner
        )

    def save_incident_case(self, case: Any, redact: bool = False) -> bool:
        return self.case_repo.save_case(case, redact=redact)

    def load_incident_case(self, case_id: str):
        return self.case_repo.load_case(case_id)

    def list_incident_cases(self) -> List[Dict[str, Any]]:
        return self.case_repo.list_cases()

    def delete_incident_case(self, case_id: str) -> bool:
        return self.case_repo.delete_case(case_id)

    def populate_case_evidence(
        self,
        case: Any,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[Any] = None,
        timeline_events: Optional[List[Any]] = None
    ):
        from analyzers.case_evidence_engine import CaseEvidenceExtractionEngine
        new_evs = CaseEvidenceExtractionEngine.extract_case_evidence(
            case_id=case.case_id,
            results=results,
            analysis=analysis,
            historical_comparison=historical_comparison,
            incident=incident,
            rci=rci,
            timeline_events=timeline_events
        )
        for ev in new_evs:
            case.add_evidence(ev)
        self.save_incident_case(case)
        return new_evs

    # Sub-Phase 6J Incident Knowledge Base Entry Points
    def save_knowledge_pattern(self, pattern: Any, redact: bool = False) -> bool:
        return self.knowledge_repo.save_pattern(pattern, redact=redact)

    def load_knowledge_pattern(self, pattern_id: str):
        return self.knowledge_repo.load_pattern(pattern_id)

    def list_knowledge_patterns(self) -> List[Any]:
        return self.knowledge_repo.list_patterns()

    def delete_knowledge_pattern(self, pattern_id: str) -> bool:
        return self.knowledge_repo.delete_pattern(pattern_id)

    def search_knowledge(self, query: str) -> List[Any]:
        return self.knowledge_repo.search_patterns(query)

    def find_similar_incidents(
        self,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[Any] = None
    ) -> List[Any]:
        from analyzers.incident_similarity import SimilarityEngine
        patterns = self.knowledge_repo.list_patterns()
        return SimilarityEngine.find_similar_patterns(
            results=results,
            analysis=analysis,
            incident=incident,
            rci=rci,
            knowledge_patterns=patterns
        )

    def generate_knowledge_recommendations(
        self,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[Any] = None,
        similar_matches: Optional[List[Any]] = None
    ) -> List[Any]:
        from analyzers.knowledge_recommendation_engine import KnowledgeRecommendationEngine
        return KnowledgeRecommendationEngine.generate_recommendations(
            results=results,
            analysis=analysis,
            incident=incident,
            rci=rci,
            similar_matches=similar_matches
        )

    def capture_case_knowledge(self, case: Any) -> Optional[Any]:
        from analyzers.investigation_engine import InvestigationDecisionEngine
        return InvestigationDecisionEngine.capture_case_knowledge(case, self.knowledge_repo)




