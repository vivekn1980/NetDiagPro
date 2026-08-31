import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis, Finding, Severity as AnalysisSeverity
from models.delta_models import SessionComparison, MetricDelta
from models.incident_models import (
    IncidentAssessment, IncidentSeverity, IncidentCategory,
    EvidenceItem, RootCauseCandidate
)
from utils.logger import logger

@dataclass
class CorrelationConfig:
    """
    Configurable threshold parameters and weights for the deterministic correlation engine.
    Allows threshold tuning without modifying core correlation logic.
    """
    dns_latency_threshold_ms: float = 150.0
    dns_multiplier_threshold: float = 2.5
    tcp_latency_threshold_ms: float = 200.0
    http_ttfb_threshold_ms: float = 1000.0
    tls_expiry_warning_days: int = 14
    mtu_warning_threshold: int = 1450
    weight_direct_evidence: float = 10.0
    weight_correlated_evidence: float = 5.0
    weight_historical_evidence: float = 3.0
    weight_contradicting_evidence: float = 8.0

class IncidentCorrelationEngine:
    """
    Sub-Phase 6F Cross-Layer Incident Correlation & Root-Cause Intelligence Engine.
    Consumes multi-layer diagnostic test results, Phase 5 telemetry, Deep DNS comparisons,
    historical session deltas, and timeline events to produce a single, evidence-backed IncidentAssessment.
    """

    def __init__(self, config: Optional[CorrelationConfig] = None):
        self.config = config or CorrelationConfig()

    def analyze_incident(
        self,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        timeline_events: Optional[List[Any]] = None
    ) -> IncidentAssessment:
        """
        Main entry point. Evaluates Scenarios A-L, calculates candidate scores,
        ranks root causes, builds evidence chains, and generates the IncidentAssessment.
        """
        assessment = IncidentAssessment()
        assessment.timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Base health score & sub-scores from DiagnosticAnalysis
        if analysis:
            assessment.health_score = analysis.health_score
            assessment.sub_scores = analysis.sub_scores or {}

        # 1. Collect All Evidence Items Across Layers
        evidence_list = self._extract_evidence(results, historical_comparison, timeline_events)
        assessment.evidence = evidence_list

        # 2. Evaluate Scenarios A-L & Build Root Cause Candidates
        candidates: List[RootCauseCandidate] = []

        c_dns = self._eval_scenario_a_dns(results, evidence_list)
        if c_dns: candidates.append(c_dns)

        c_net = self._eval_scenario_b_reachability(results, evidence_list)
        if c_net: candidates.append(c_net)

        c_503 = self._eval_scenario_c_http503(results, evidence_list)
        if c_503: candidates.append(c_503)

        c_404 = self._eval_scenario_d_http404(results, evidence_list)
        if c_404: candidates.append(c_404)

        c_waf = self._eval_scenario_e_waf(results, evidence_list)
        if c_waf: candidates.append(c_waf)

        c_rate = self._eval_scenario_f_rate_limit(results, evidence_list)
        if c_rate: candidates.append(c_rate)

        c_ddos = self._eval_scenario_g_ddos(results, evidence_list)
        if c_ddos: candidates.append(c_ddos)

        c_tls = self._eval_scenario_h_tls(results, evidence_list)
        if c_tls: candidates.append(c_tls)

        c_mtu = self._eval_scenario_i_mtu(results, evidence_list)
        if c_mtu: candidates.append(c_mtu)

        c_cdn = self._eval_scenario_j_cdn(results, evidence_list)
        if c_cdn: candidates.append(c_cdn)

        c_ott = self._eval_scenario_k_ott(results, evidence_list)
        candidates.extend(c_ott)

        c_hist = self._eval_scenario_l_historical(historical_comparison, evidence_list)
        if c_hist: candidates.append(c_hist)

        # 3. Score & Rank Candidates
        self._score_and_rank_candidates(candidates)

        # 4. Finalize Assessment Summary, Primary Root Cause, Alternatives & Layers
        if candidates:
            assessment.primary_root_cause = candidates[0]
            assessment.primary_category = candidates[0].category
            assessment.confidence = candidates[0].confidence
            assessment.title = candidates[0].title
            assessment.root_cause_candidates = candidates
            assessment.alternative_causes = candidates[1:]
        else:
            assessment.title = "All Network Layers Healthy"
            assessment.summary = "No anomalous root-cause candidates identified across diagnostic layers."
            assessment.confidence = "HIGH"
            assessment.severity = IncidentSeverity.INFO
            assessment.primary_category = IncidentCategory.NETWORK

        # Determine Severity based on health score and candidates
        assessment.severity = self._determine_severity(assessment.health_score, candidates)

        # Affected Layers
        assessment.affected_layers = self._determine_affected_layers(results, candidates)

        # Historical Changes summary
        if historical_comparison and historical_comparison.metric_deltas:
            assessment.historical_changes = [
                f"{m.metric_name}: {m.previous_value} -> {m.current_value} ({m.direction.value if hasattr(m.direction, 'value') else m.direction})"
                for m in historical_comparison.metric_deltas
            ]

        # Recommendations collection
        recs = []
        for c in candidates[:3]:
            for act in c.recommended_actions:
                if act not in recs:
                    recs.append(act)
        assessment.recommendations = recs

        # Formulate Incident Summary text
        assessment.summary = self._generate_incident_summary(assessment)

        return assessment

    def _extract_evidence(
        self,
        results: List[TestResult],
        historical: Optional[SessionComparison],
        timeline: Optional[List[Any]]
    ) -> List[EvidenceItem]:
        items: List[EvidenceItem] = []

        for r in results:
            if r.status in [TestStatus.FAILED, TestStatus.WARNING]:
                items.append(EvidenceItem(
                    source_test=r.test_name,
                    category=r.test_name.split()[0],
                    description=f"{r.test_name} returned status {r.status.value}",
                    observed_value=r.summary,
                    expected_value="PASS",
                    severity="ERROR" if r.status == TestStatus.FAILED else "WARNING",
                    confidence="HIGH"
                ))
            if r.metrics:
                m = r.metrics
                if r.test_name == "Deep DNS Diagnostics":
                    if m.get("consistency_status") == "INCONSISTENT":
                        items.append(EvidenceItem(
                            source_test=r.test_name,
                            category="DNS",
                            description="Public DNS resolver responses are inconsistent across resolvers",
                            observed_value="INCONSISTENT",
                            expected_value="CONSISTENT",
                            severity="WARNING",
                            confidence="MEDIUM"
                        ))

        if historical and historical.metric_deltas:
            for md in historical.metric_deltas:
                if md.severity in ["DEGRADED", "CRITICAL"]:
                    items.append(EvidenceItem(
                        source_test="Historical Session Comparison",
                        category="HISTORICAL",
                        description=f"Historical metric shift in {md.metric_name}",
                        observed_value=md.current_value,
                        expected_value=md.previous_value,
                        severity="WARNING",
                        confidence="HIGH"
                    ))

        return items

    # --- Scenario Evaluators ---

    def _eval_scenario_a_dns(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        dns_res = next((r for r in results if r.test_name in ["DNS Resolution", "Deep DNS Diagnostics"]), None)
        tcp_res = next((r for r in results if r.test_name in ["TCP Connectivity", "TCP Service Ports"]), None)
        http_res = next((r for r in results if r.test_name in ["HTTP/HTTPS Endpoint Test", "Advanced HTTP/HTTPS Analysis"]), None)

        if not dns_res or not dns_res.metrics:
            return None

        m = dns_res.metrics
        comparisons = m.get("resolver_comparisons", [])
        comp_a = next((c for c in comparisons if c.get("record_type") == "A"), None) if comparisons else None

        sys_lat = 0.0
        pub_avg = 0.0
        if comp_a:
            r_list = comp_a.get("resolver_results", [])
            sys_r = next((r for r in r_list if r.get("resolver_name") == "System"), None)
            pub_lats = [r.get("response_time_ms", 0.0) for r in r_list if r.get("resolver_name") != "System" and r.get("status") == "SUCCESS"]
            if sys_r and sys_r.get("status") == "SUCCESS":
                sys_lat = sys_r.get("response_time_ms", 0.0)
            if pub_lats:
                pub_avg = sum(pub_lats) / len(pub_lats)

        is_slow = (sys_lat >= self.config.dns_latency_threshold_ms and sys_lat >= (pub_avg * self.config.dns_multiplier_threshold)) or (dns_res.status == TestStatus.WARNING and "slow" in dns_res.summary.lower())

        if is_slow:
            tcp_ok = tcp_res and tcp_res.status == TestStatus.PASS
            http_ok = http_res and http_res.status in [TestStatus.PASS, TestStatus.WARNING]

            supp = [e for e in evidence if e.category == "DNS"]
            contra = [e for e in evidence if e.source_test in ["TCP Connectivity", "HTTP/HTTPS Endpoint Test"] and e.severity == "ERROR"]

            cand = RootCauseCandidate(
                category=IncidentCategory.DNS,
                title="Likely DNS Resolver / Local DNS Performance Issue",
                confidence="HIGH" if (tcp_ok and pub_avg > 0) else "MEDIUM",
                supporting_evidence=supp,
                contradicting_evidence=contra,
                explanation=f"System DNS ({sys_lat:.0f} ms) -> Public DNS Avg ({pub_avg:.0f} ms) -> {sys_lat/max(pub_avg,1.0):.1f}x slower -> Transport Healthy -> Likely DNS Resolver Issue",
                recommended_actions=[
                    "Check configured local DNS server responsiveness or update adapter DNS to public resolvers (1.1.1.1 / 8.8.8.8).",
                    "Verify local router DNS proxy status."
                ]
            )
            return cand
        return None

    def _eval_scenario_b_reachability(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        dns_res = next((r for r in results if r.test_name == "DNS Resolution"), None)
        ping_res = next((r for r in results if r.test_name == "Ping Execution"), None)
        tcp_res = next((r for r in results if r.test_name == "TCP Connectivity"), None)
        http_res = next((r for r in results if r.test_name == "HTTP/HTTPS Endpoint Test"), None)

        dns_failed = dns_res and dns_res.status == TestStatus.FAILED
        ping_failed = ping_res and ping_res.status == TestStatus.FAILED
        tcp_failed = tcp_res and tcp_res.status == TestStatus.FAILED
        http_failed = http_res and http_res.status == TestStatus.FAILED

        if dns_failed and ping_failed and tcp_failed:
            cand = RootCauseCandidate(
                category=IncidentCategory.NETWORK,
                title="Likely Network Reachability or Complete Transport Failure",
                confidence="HIGH" if http_failed else "MEDIUM",
                supporting_evidence=[e for e in evidence if e.severity == "ERROR"],
                explanation="DNS Failed -> Ping Failed -> TCP Failed -> HTTP Failed -> Complete Network Reachability Failure",
                recommended_actions=[
                    "Verify physical link connection, default gateway, and local IP assignment.",
                    "Check local firewall rules blocking outbound UDP/TCP transport."
                ]
            )
            return cand
        return None

    def _eval_scenario_c_http503(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        http_res = next((r for r in results if "HTTP" in r.test_name), None)
        tcp_res = next((r for r in results if "TCP" in r.test_name), None)

        if http_res and "503" in (http_res.raw_output or http_res.summary):
            tcp_pass = tcp_res and tcp_res.status == TestStatus.PASS
            cand = RootCauseCandidate(
                category=IncidentCategory.HTTP,
                title="Likely HTTP Service / Server-Side Availability Issue (503 Service Unavailable)",
                confidence="HIGH" if tcp_pass else "MEDIUM",
                supporting_evidence=[e for e in evidence if "HTTP" in e.source_test],
                explanation="DNS PASS -> TCP PASS -> TLS PASS -> HTTP 503 -> Likely Server-Side Availability Issue",
                recommended_actions=[
                    "Inspect origin application server status and backend service health.",
                    "Check load balancer upstream pool members."
                ]
            )
            return cand
        return None

    def _eval_scenario_d_http404(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        http_res = next((r for r in results if "HTTP" in r.test_name), None)
        tcp_res = next((r for r in results if "TCP" in r.test_name), None)

        if http_res and "404" in (http_res.raw_output or http_res.summary):
            cand = RootCauseCandidate(
                category=IncidentCategory.HTTP,
                title="HTTP Client / Resource Path Error (404 Not Found)",
                confidence="HIGH",
                supporting_evidence=[e for e in evidence if "HTTP" in e.source_test],
                explanation="DNS PASS -> TCP PASS -> HTTP 404 -> Client Resource Path Error (Network Transport Healthy)",
                recommended_actions=[
                    "Verify target URL path syntax and resource availability."
                ]
            )
            return cand
        return None

    def _eval_scenario_e_waf(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        waf_res = next((r for r in results if "WAF" in r.test_name), None)
        http_res = next((r for r in results if "HTTP" in r.test_name), None)

        has_waf_block = (waf_res and waf_res.status in [TestStatus.WARNING, TestStatus.FAILED]) or \
                        (http_res and any(code in (http_res.raw_output or "") for code in ["403", "406", "cf-ray", "captcha", "block"]))

        if has_waf_block:
            cand = RootCauseCandidate(
                category=IncidentCategory.WAF,
                title="Possible WAF / Access Policy Block",
                confidence="HIGH" if waf_res and waf_res.status != TestStatus.PASS else "MEDIUM",
                supporting_evidence=[e for e in evidence if "WAF" in e.source_test or "HTTP" in e.source_test],
                explanation="HTTP 403/406 / WAF Challenge Headers Detected -> Transport Healthy -> Possible Access Policy Block",
                recommended_actions=[
                    "Check client IP against WAF access policies, GeoIP rules, and User-Agent blocks.",
                    "Review security gateway access logs."
                ]
            )
            return cand
        return None

    def _eval_scenario_f_rate_limit(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        http_res = next((r for r in results if "HTTP" in r.test_name), None)
        waf_res = next((r for r in results if "WAF" in r.test_name), None)

        has_429 = (http_res and "429" in (http_res.raw_output or http_res.summary)) or \
                  (waf_res and "429" in (waf_res.raw_output or waf_res.summary))

        if has_429:
            cand = RootCauseCandidate(
                category=IncidentCategory.RATE_LIMIT,
                title="Likely Rate Limiting / Client Throttling (429 Too Many Requests)",
                confidence="HIGH",
                supporting_evidence=[e for e in evidence if "HTTP" in e.source_test or "WAF" in e.source_test],
                explanation="HTTP 429 / Retry-After Headers Observed -> Rate Limiting Active (Not DDoS)",
                recommended_actions=[
                    "Reduce client request concurrency and respect Retry-After header intervals.",
                    "Review API rate limit quotas."
                ]
            )
            return cand
        return None

    def _eval_scenario_g_ddos(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        ddos_res = next((r for r in results if "DDoS" in r.test_name), None)
        if ddos_res and ddos_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            cand = RootCauseCandidate(
                category=IncidentCategory.SECURITY,
                title="DDoS-Like / Traffic Pressure Symptoms",
                confidence="MEDIUM",
                supporting_evidence=[e for e in evidence if "DDoS" in e.source_test],
                explanation="Repeated 429/503 + Severe Latency Spikes -> Traffic Pressure Symptoms. (Disclaimer: DDoS activity cannot be confirmed from client-side diagnostics.)",
                recommended_actions=[
                    "Notify upstream network provider or DDoS protection service to analyze edge traffic logs."
                ]
            )
            return cand
        return None

    def _eval_scenario_h_tls(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        tls_res = next((r for r in results if "TLS" in r.test_name), None)
        if tls_res and tls_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            cand = RootCauseCandidate(
                category=IncidentCategory.TLS,
                title="Likely TLS / Certificate Configuration Issue",
                confidence="HIGH",
                supporting_evidence=[e for e in evidence if "TLS" in e.source_test],
                explanation=f"TLS Diagnostics status: {tls_res.status.value} -> {tls_res.summary}",
                recommended_actions=[
                    "Renew expiring TLS certificate or correct SAN domain hostname mismatch.",
                    "Verify trust chain intermediate CA certificates."
                ]
            )
            return cand
        return None

    def _eval_scenario_i_mtu(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        mtu_res = next((r for r in results if "MTU" in r.test_name), None)
        if mtu_res and (mtu_res.status in [TestStatus.WARNING, TestStatus.FAILED] or "PMTU" in mtu_res.summary):
            cand = RootCauseCandidate(
                category=IncidentCategory.MTU,
                title="Possible Path MTU / Packet Fragmentation Issue",
                confidence="MEDIUM",
                supporting_evidence=[e for e in evidence if "MTU" in e.source_test],
                explanation="PMTU Discovery Bottleneck / DF Bit Drop Observed -> Packet Fragmentation Issue",
                recommended_actions=[
                    "Adjust local interface MTU or check router ICMP Type 3 Code 4 fragmentation responses."
                ]
            )
            return cand
        return None

    def _eval_scenario_j_cdn(self, results: List[TestResult], evidence: List[EvidenceItem]) -> Optional[RootCauseCandidate]:
        cdn_res = next((r for r in results if "CDN" in r.test_name), None)
        cache_res = next((r for r in results if "Cache" in r.test_name), None)

        if (cdn_res and cdn_res.status == TestStatus.WARNING) or (cache_res and cache_res.status == TestStatus.WARNING):
            cand = RootCauseCandidate(
                category=IncidentCategory.CDN,
                title="Possible CDN Delivery / Edge Performance Issue",
                confidence="MEDIUM",
                supporting_evidence=[e for e in evidence if "CDN" in e.source_test or "Cache" in e.source_test],
                explanation="CDN Provider Active -> TTFB / Cache Miss Penalty Detected -> Edge Delivery Degradation",
                recommended_actions=[
                    "Inspect CDN edge cache rule headers (Cache-Control, s-maxage).",
                    "Verify origin fetch latency from CDN POPs."
                ]
            )
            return cand
        return None

    def _eval_scenario_k_ott(self, results: List[TestResult], evidence: List[EvidenceItem]) -> List[RootCauseCandidate]:
        cands = []
        man_res = next((r for r in results if "OTT" in r.test_name or "Manifest" in r.test_name), None)
        seg_res = next((r for r in results if "Segment" in r.test_name), None)

        if man_res and man_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            if "DRM" in man_res.summary or "DRM" in (man_res.raw_output or ""):
                cands.append(RootCauseCandidate(
                    category=IncidentCategory.DRM,
                    title="Likely OTT DRM Signaling / License Issue",
                    confidence="HIGH",
                    supporting_evidence=[e for e in evidence if "OTT" in e.source_test],
                    explanation="Manifest accessible -> DRM Key/Signaling Missing -> DRM Initialization Failure",
                    recommended_actions=["Verify PSSH / KEYFORMAT tags in HLS/DASH manifest."]
                ))
            else:
                cands.append(RootCauseCandidate(
                    category=IncidentCategory.OTT,
                    title="Likely OTT HLS/DASH Manifest Syntax or Variant Error",
                    confidence="HIGH",
                    supporting_evidence=[e for e in evidence if "OTT" in e.source_test],
                    explanation="Manifest fetch/parse error -> Variant playlist unreachable",
                    recommended_actions=["Validate HLS #EXTM3U tags and variant stream URLs."]
                ))

        if seg_res and seg_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            cands.append(RootCauseCandidate(
                category=IncidentCategory.OTT,
                title="Likely OTT Media Segment Delivery Bottleneck",
                confidence="MEDIUM",
                supporting_evidence=[e for e in evidence if "Segment" in e.source_test],
                explanation="Manifest parsed -> Segment download latency / HTTP error -> ABR Ladder Stall",
                recommended_actions=["Check CDN edge caching for .ts / .m4s segment chunks."]
            ))
        return cands

    def _eval_scenario_l_historical(
        self,
        historical: Optional[SessionComparison],
        evidence: List[EvidenceItem]
    ) -> Optional[RootCauseCandidate]:
        if historical and historical.overall_change_status in ["DEGRADED", "CRITICAL"]:
            cand = RootCauseCandidate(
                category=IncidentCategory.PERFORMANCE,
                title="Significant Historical Performance Degradation Detected",
                confidence="HIGH",
                supporting_evidence=[e for e in evidence if e.category == "HISTORICAL"],
                explanation=f"Health score dropped from {historical.previous_health_score} to {historical.current_health_score} (Delta: {historical.health_score_delta}). {historical.summary}",
                recommended_actions=[
                    "Review recent infrastructure modifications or ISP routing changes."
                ]
            )
            return cand
        return None

    # --- Scoring & Summary Helpers ---

    def _score_and_rank_candidates(self, candidates: List[RootCauseCandidate]):
        for c in candidates:
            score = 0.0
            score += len(c.supporting_evidence) * self.config.weight_direct_evidence
            if c.confidence == "HIGH":
                score += 15.0
            elif c.confidence == "MEDIUM":
                score += 8.0
            score -= len(c.contradicting_evidence) * self.config.weight_contradicting_evidence
            c.score = max(score, 1.0)

        candidates.sort(key=lambda x: x.score, reverse=True)

    def _determine_severity(self, health_score: int, candidates: List[RootCauseCandidate]) -> IncidentSeverity:
        if health_score < 50:
            return IncidentSeverity.CRITICAL
        elif health_score < 70:
            return IncidentSeverity.HIGH
        elif health_score < 90 or (candidates and candidates[0].confidence == "HIGH"):
            return IncidentSeverity.MEDIUM
        elif candidates:
            return IncidentSeverity.LOW
        return IncidentSeverity.INFO

    def _determine_affected_layers(self, results: List[TestResult], candidates: List[RootCauseCandidate]) -> List[str]:
        layers = []
        for c in candidates:
            cat_val = c.category.value if isinstance(c.category, IncidentCategory) else str(c.category)
            if cat_val not in layers:
                layers.append(cat_val)
        if not layers:
            layers = ["None (All Layers Healthy)"]
        return layers

    def _generate_incident_summary(self, assessment: IncidentAssessment) -> str:
        lines = ["=== INCIDENT ASSESSMENT SUMMARY ==="]
        lines.append(f"Severity: {assessment.severity.value}")
        lines.append(f"Overall Health Score: {assessment.health_score}/100")
        lines.append(f"Primary Category: {assessment.primary_category.value}")
        lines.append(f"Primary Likely Issue: {assessment.title}")
        lines.append(f"Confidence Level: {assessment.confidence}")
        lines.append(f"Affected Layers: {', '.join(assessment.affected_layers)}")
        lines.append("")

        if assessment.primary_root_cause:
            lines.append(f"Explanation: {assessment.primary_root_cause.explanation}")

        if assessment.recommendations:
            lines.append("\nRecommended Actions:")
            for idx, rec in enumerate(assessment.recommendations, 1):
                lines.append(f"  {idx}. {rec}")

        return "\n".join(lines)
