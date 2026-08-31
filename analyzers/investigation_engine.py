import datetime
from typing import List, Dict, Any, Optional, Tuple

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment
from models.root_cause_models import RootCauseIntelligence
from models.investigation_models import (
    IncidentInvestigation, InvestigationState, InvestigationEvidence, InvestigationStep, EvidenceType
)
from analyzers.evidence_engine import EvidenceExtractionEngine

class InvestigationDecisionEngine:
    """
    Deterministic decision engine for creating, advancing, and guiding production incident investigations.
    Enforces valid state transitions and generates prioritized, context-aware investigation checklists.
    """

    ALLOWED_TRANSITIONS = {
        InvestigationState.NEW: [InvestigationState.INVESTIGATING, InvestigationState.CLOSED],
        InvestigationState.INVESTIGATING: [InvestigationState.EVIDENCE_COLLECTED, InvestigationState.CLOSED],
        InvestigationState.EVIDENCE_COLLECTED: [InvestigationState.ROOT_CAUSE_IDENTIFIED, InvestigationState.INVESTIGATING, InvestigationState.CLOSED],
        InvestigationState.ROOT_CAUSE_IDENTIFIED: [InvestigationState.REMEDIATION_IN_PROGRESS, InvestigationState.EVIDENCE_COLLECTED, InvestigationState.CLOSED],
        InvestigationState.REMEDIATION_IN_PROGRESS: [InvestigationState.VERIFICATION_REQUIRED, InvestigationState.CLOSED],
        InvestigationState.VERIFICATION_REQUIRED: [InvestigationState.VERIFIED, InvestigationState.ROOT_CAUSE_IDENTIFIED, InvestigationState.CLOSED],
        InvestigationState.VERIFIED: [InvestigationState.CLOSED],
        InvestigationState.CLOSED: [InvestigationState.INVESTIGATING]
    }

    @classmethod
    def create_investigation(
        cls,
        session_id: str,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[RootCauseIntelligence] = None
    ) -> IncidentInvestigation:
        # Extract evidence chain
        evidence = EvidenceExtractionEngine.extract_evidence(
            results=results,
            analysis=analysis,
            historical_comparison=historical_comparison,
            incident=incident,
            rci=rci
        )

        # Primary Cause details
        prc_dict = {}
        if rci and rci.primary_root_cause:
            prc_dict = rci.primary_root_cause if isinstance(rci.primary_root_cause, dict) else {"title": str(rci.primary_root_cause)}
        elif incident and incident.title:
            prc_dict = {
                "title": incident.title,
                "category": incident.primary_category.value if hasattr(incident.primary_category, "value") else str(incident.primary_category),
                "confidence": incident.confidence
            }

        # Fallback: Infer primary cause from non-passing test results if needed
        if not prc_dict or prc_dict.get("title") in [None, "", "All Network Layers Healthy"]:
            for res in results:
                if res.status != TestStatus.PASS:
                    combined_txt = f"{res.test_name} {res.summary} {res.raw_output}".upper()
                    if "429" in combined_txt or "RATE" in combined_txt:
                        prc_dict = {"title": "HTTP 429 Rate Limit Enforced", "category": "RATE_LIMIT"}
                        break
                    elif "WAF" in combined_txt:
                        prc_dict = {"title": "WAF Security Block", "category": "WAF"}
                        break
                    elif "503" in combined_txt:
                        prc_dict = {"title": "HTTP 503 Service Unavailable", "category": "HTTP"}
                        break
                    elif "404" in combined_txt:
                        prc_dict = {"title": "HTTP 404 Not Found", "category": "HTTP"}
                        break
                    elif "403" in combined_txt:
                        prc_dict = {"title": "HTTP 403 Forbidden / Security Block", "category": "WAF"}
                        break
                    elif "DNS" in combined_txt:
                        prc_dict = {"title": res.summary or res.test_name, "category": "DNS"}
                        break
                    elif "TLS" in combined_txt or "CERTIFICATE" in combined_txt:
                        prc_dict = {"title": res.summary or res.test_name, "category": "TLS"}
                        break
                    elif "CDN" in combined_txt:
                        prc_dict = {"title": res.summary or res.test_name, "category": "CDN"}
                        break
                    elif "MTU" in combined_txt:
                        prc_dict = {"title": res.summary or res.test_name, "category": "MTU"}
                        break
                    elif "OTT" in combined_txt or "HLS" in combined_txt or "DRM" in combined_txt:
                        prc_dict = {"title": res.summary or res.test_name, "category": "OTT"}
                        break
                    else:
                        prc_dict = {"title": res.summary or res.test_name, "category": "GENERAL"}


        if not prc_dict:
            prc_dict = {"title": "All Network Layers Healthy", "category": "GENERAL", "confidence": "HIGH"}

        conf_str = rci.primary_confidence if rci else (incident.confidence if incident else "HIGH")

        # Generate recommended investigation steps
        category_str = prc_dict.get("category", "GENERAL").upper()
        title_str = prc_dict.get("title", "")
        steps = cls.generate_investigation_steps(category_str, title_str, results)

        inv = IncidentInvestigation(
            session_id=session_id,
            state=InvestigationState.NEW,
            evidence=evidence,
            investigation_steps=steps,
            primary_root_cause=prc_dict,
            alternative_causes=rci.alternative_causes if rci else [],
            confidence=conf_str,
            verification_status="UNVERIFIED",
            notes=[f"Investigation created for session {session_id[:8]} at {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}."]
        )

        # Auto-advance to INVESTIGATING
        cls.transition_state(inv, InvestigationState.INVESTIGATING, "Investigation automatically initiated.")
        return inv

    @classmethod
    def transition_state(cls, investigation: IncidentInvestigation, target_state: InvestigationState, reason: str = "") -> bool:
        curr_state = investigation.state
        if target_state not in cls.ALLOWED_TRANSITIONS.get(curr_state, []):
            raise ValueError(f"Invalid investigation state transition from {curr_state.value} to {target_state.value}.")

        investigation.state = target_state
        investigation.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        msg = f"State changed from {curr_state.value} to {target_state.value}"
        if reason:
            msg += f": {reason}"
        investigation.notes.append(msg)
        return True

    @classmethod
    def get_next_recommended_step(cls, investigation: IncidentInvestigation) -> Optional[InvestigationStep]:
        for step in investigation.investigation_steps:
            if step.status == "PENDING":
                return step
        return None

    @classmethod
    def generate_investigation_steps(cls, category: str, title: str, results: List[TestResult]) -> List[InvestigationStep]:
        steps: List[InvestigationStep] = []
        comb = f"{category} {title}".upper()

        if "DNS" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Compare System DNS vs Public Resolvers", description="Evaluate response time difference between local system resolver and public resolvers (1.1.1.1, 8.8.8.8).", reason="Identify local DNS resolver latency/slowness.", priority="P1", verification_method="Deep DNS Resolver Comparison"),
                InvestigationStep(sequence=2, title="Inspect Local Resolver & Hosts File", description="Check local DNS server IP, router gateway settings, and C:\\Windows\\System32\\drivers\\etc\\hosts.", reason="Rule out local configuration override or corrupt resolver.", priority="P1", verification_method="Local Network Config Audit"),
                InvestigationStep(sequence=3, title="Flush DNS Cache & Re-test", description="Execute ipconfig /flushdns and re-run DNS Resolution.", reason="Clear cached stale entries.", priority="P2", verification_method="DNS Test Re-execution")
            ])

        elif "TLS" in comb or "CERTIFICATE" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Inspect Certificate Expiry & SAN Names", description="Check SSL certificate expiration date and Subject Alternative Names.", reason="Identify expired certificate or SAN hostname mismatch.", priority="P1", verification_method="TLS Analyzer Test"),
                InvestigationStep(sequence=2, title="Validate Local System Clock & Trust Store", description="Ensure local device system time matches UTC time within 60 seconds.", reason="Prevent false positive certificate validity errors.", priority="P1", verification_method="System Time Check"),
                InvestigationStep(sequence=3, title="Audit Server Protocol & Cipher Suite", description="Inspect supported TLS protocols (TLS 1.2/1.3) and cipher suite negotiation.", reason="Rule out deprecated protocol negotiation failure.", priority="P2", verification_method="TLS Protocol Audit")
            ])

        elif "WAF" in comb or "RATE" in comb or "429" in comb or "403" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Inspect WAF Security Policy & Client IP Block", description="Check client public IP against WAF security block rules.", reason="HTTP 403/429 indicates security filtering or rate-limit enforcement.", priority="P1", verification_method="WAF Security Policy Audit"),
                InvestigationStep(sequence=2, title="Evaluate Rate-Limit Headers (Retry-After)", description="Inspect Retry-After and X-RateLimit headers.", reason="Identify specific request rate limit quota breach.", priority="P1", verification_method="WAF & Rate Limit Test")
            ])

        elif "HTTP" in comb or "503" in comb or "404" in comb:
            if "503" in comb:
                steps.extend([
                    InvestigationStep(sequence=1, title="Verify Web Application & Origin Pool", description="Check backend web server service state and application pool status for HTTP 503.", reason="HTTP 503 indicates backend service unavailable/overloaded.", priority="P1", verification_method="Web Service Status Check"),
                    InvestigationStep(sequence=2, title="Inspect Load Balancer & Reverse Proxy Logs", description="Review NGINX/IIS/HAProxy access logs for backend 503 errors.", reason="Isolate proxy gateway from origin application server.", priority="P1", verification_method="Reverse Proxy Log Audit")
                ])
            elif "404" in comb:
                steps.extend([
                    InvestigationStep(sequence=1, title="Verify Target URL Path & Route Rules", description="Check URL path syntax, trailing slashes, and routing tables for HTTP 404.", reason="HTTP 404 indicates missing endpoint resource.", priority="P1", verification_method="URL Path Audit"),
                    InvestigationStep(sequence=2, title="Inspect Server Rewrite & Virtual Host Config", description="Review web server rewrite engine rules and virtual host configuration.", reason="Ensure request routes to correct root directory.", priority="P2", verification_method="Virtual Host Config Audit")
                ])
            else:
                steps.extend([
                    InvestigationStep(sequence=1, title="Inspect HTTP Response Headers & Status Code", description="Review HTTP status code, Server header, and response TTFB.", reason="Determine service availability and endpoint health.", priority="P1", verification_method="HTTP Endpoint Test"),
                    InvestigationStep(sequence=2, title="Verify Transport Layer & Port 443 Reachability", description="Check TCP connectivity to port 443.", reason="Rule out transport-layer socket failure.", priority="P2", verification_method="TCP Connectivity Test")
                ])


        elif "CDN" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Inspect CDN Edge PoP Response Headers (Cache Status)", description="Review CF-Cache-Status, Age, and X-Cache headers.", reason="Identify CDN cache miss or origin fetch degradation.", priority="P1", verification_method="CDN Edge Detector Test"),

                InvestigationStep(sequence=2, title="Verify Origin Shield & Routing Path", description="Check origin server reachability and DNS CNAME routing.", reason="Isolate CDN Edge PoP from Origin infrastructure.", priority="P2", verification_method="Passive CDN Diagnostic")
            ])

        elif "MTU" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Check Interface PMTU & Fragmentation Drops", description="Identify Path MTU size bottleneck and Don't Fragment packet drops.", reason="Large packet drops cause silent HTTP connection stalls.", priority="P1", verification_method="Path MTU Test"),
                InvestigationStep(sequence=2, title="Adjust MSS Clamping / Local Gateway MTU", description="Configure local network adapter MTU to 1400/1500 bytes.", reason="Normalize packet sizing across WAN interface.", priority="P2", verification_method="Network Adapter Config")
            ])

        elif "OTT" in comb or "DRM" in comb or "HLS" in comb or "MANIFEST" in comb:
            steps.extend([
                InvestigationStep(sequence=1, title="Validate HLS/DASH Manifest & Segment Availability", description="Parse playlist manifest syntax and check segment HTTP status.", reason="Missing media segments cause stream playback buffering/failure.", priority="P1", verification_method="OTT Manifest Test"),
                InvestigationStep(sequence=2, title="Verify DRM License Server Reachability", description="Check Widevine/PlayReady DRM license acquisition endpoint.", reason="Licensing server timeouts prevent content decryption.", priority="P2", verification_method="DRM Keyformat Audit")
            ])

        else:
            steps.extend([
                InvestigationStep(sequence=1, title="Monitor Endpoint Latency & Jitter Trends", description="Perform continuous ping monitoring to establish latency stability.", reason="Maintain baseline quality telemetry.", priority="P1", verification_method="Ping Execution Test"),
                InvestigationStep(sequence=2, title="Archive Diagnostic Baseline Session", description="Save clean session report to Session Repository.", reason="Provide historical baseline for future comparisons.", priority="P2", verification_method="Session Repository Audit")
            ])

        return steps

    @classmethod
    def capture_case_knowledge(cls, case: Any, knowledge_repo: Any) -> Optional[Any]:
        """
        Sub-Phase 6J Entry Point for operator-approved knowledge capture from a closed/verified case.
        """
        from models.investigation_models import InvestigationState
        if case.state not in [InvestigationState.VERIFIED, InvestigationState.CLOSED]:
            raise ValueError(f"Cannot capture knowledge pattern from case in state '{case.state.value}'. Case must be VERIFIED or CLOSED.")

        from analyzers.knowledge_extractor import KnowledgeExtractionEngine
        from models.audit_models import AuditEventType

        pattern = KnowledgeExtractionEngine.extract_pattern_from_case(case)
        if knowledge_repo.save_pattern(pattern):
            case.knowledge_pattern_ids.append(pattern.pattern_id)
            case.knowledge_capture_status = "CAPTURED"
            case.add_audit_event(
                event_type=AuditEventType.NOTE_ADDED,
                message=f"Knowledge pattern '{pattern.title}' (ID: {pattern.pattern_id[:8]}) captured and published to knowledge repository.",
                metadata={"pattern_id": pattern.pattern_id}
            )
            return pattern
        return None

