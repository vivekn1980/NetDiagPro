import datetime
from typing import Dict, Any, List, Optional, Tuple, Union
from models.delta_models import (
    MetricDelta, SessionComparison, DeltaSeverity, DeltaDirection
)
from utils.logger import logger

class DeltaThresholds:
    """
    Centralized configurable thresholds for historical session comparison.
    Zero magic numbers scattered across code.
    """
    LATENCY_DEGRADATION_PCT: float = 50.0      # >= 50% increase
    LATENCY_SEVERE_PCT: float = 100.0          # >= 100% increase
    LATENCY_MIN_ABSOLUTE_MS: float = 10.0      # Minimum absolute delta (ms) to avoid noise on small values

    HEALTH_WARN_DROP: int = 5
    HEALTH_DEGRADED_DROP: int = 10
    HEALTH_CRITICAL_DROP: int = 20
    HEALTH_IMPROVED_BOOST: int = 5

    TLS_WARNING_DAYS: int = 30
    TLS_CRITICAL_DAYS: int = 7


class SessionComparator:
    """
    Evidence-based historical session comparison engine.
    Compares current diagnostic session against a previous comparable session
    for the same normalized target and detects health score shifts, latency degradations,
    CDN provider changes, TLS expiry shifts, new failures, and resolved issues.
    """

    def compare(self, current_session: Any, previous_session: Any) -> SessionComparison:
        """
        Executes structured comparison between current and previous session.
        Accepts both DiagnosticSession objects and serialized dictionaries.
        """
        curr_dict = current_session.to_dict(redact_sensitive=False) if hasattr(current_session, "to_dict") else (current_session or {})
        prev_dict = previous_session.to_dict(redact_sensitive=False) if hasattr(previous_session, "to_dict") else (previous_session or {})

        curr_id = curr_dict.get("session_id", "")
        prev_id = prev_dict.get("session_id", "")

        # Target Hostname Normalization & Verification
        curr_target = self._extract_hostname(curr_dict)
        prev_target = self._extract_hostname(prev_dict)

        if not curr_target or not prev_target or not self._targets_match(curr_target, prev_target):
            logger.info(f"Session comparison skipped: targets do not match ('{curr_target}' vs '{prev_target}').")
            return SessionComparison(
                current_session_id=curr_id,
                previous_session_id=prev_id,
                target_hostname=curr_target,
                overall_change_status="NOT_COMPARABLE",
                summary="Previous session target does not match current target."
            )

        comp = SessionComparison(
            current_session_id=curr_id,
            previous_session_id=prev_id,
            target_hostname=curr_target
        )

        # 1. Health Score Comparison
        curr_health = self._extract_health_score(curr_dict)
        prev_health = self._extract_health_score(prev_dict)
        health_delta = curr_health - prev_health

        comp.current_health_score = curr_health
        comp.previous_health_score = prev_health
        comp.health_score_delta = health_delta

        if health_delta <= -DeltaThresholds.HEALTH_CRITICAL_DROP:
            comp.health_direction = DeltaDirection.DEGRADED
        elif health_delta <= -DeltaThresholds.HEALTH_DEGRADED_DROP:
            comp.health_direction = DeltaDirection.DEGRADED
        elif health_delta <= -DeltaThresholds.HEALTH_WARN_DROP:
            comp.health_direction = DeltaDirection.DEGRADED
        elif health_delta >= DeltaThresholds.HEALTH_IMPROVED_BOOST:
            comp.health_direction = DeltaDirection.IMPROVED
        else:
            comp.health_direction = DeltaDirection.UNCHANGED

        # 2. Test Module Map Building
        curr_tests = self._map_test_results(curr_dict.get("test_results", []))
        prev_tests = self._map_test_results(prev_dict.get("test_results", []))

        # 3. Test Status & Failure / Warning Differencing
        self._compare_test_statuses(curr_tests, prev_tests, comp)

        # 4. Metric Deltas (DNS, TCP, HTTP, CDN, TLS, Ping)
        self._compare_dns_metrics(curr_tests, prev_tests, comp)
        self._compare_tcp_metrics(curr_tests, prev_tests, comp)
        self._compare_http_metrics(curr_tests, prev_tests, comp)
        self._compare_cdn_metrics(curr_tests, prev_tests, comp)
        self._compare_tls_metrics(curr_tests, prev_tests, comp)
        self._compare_ping_metrics(curr_tests, prev_tests, comp)

        # 5. Overall Status Classification & Summary Generation
        self._finalize_comparison(comp)

        return comp

    def _extract_hostname(self, session_dict: Dict[str, Any]) -> str:
        target_info = session_dict.get("target", {})
        if isinstance(target_info, dict) and target_info.get("hostname"):
            return target_info.get("hostname", "").strip().lower()
        return (session_dict.get("hostname") or session_dict.get("target_input") or "").strip().lower()

    def _targets_match(self, h1: str, h2: str) -> bool:
        h1_c = h1.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        h2_c = h2.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
        return h1_c == h2_c or h1_c in h2_c or h2_c in h1_c

    def _extract_health_score(self, session_dict: Dict[str, Any]) -> int:
        health_scores = session_dict.get("health_scores", {})
        if isinstance(health_scores, dict) and "overall_score" in health_scores:
            return int(health_scores.get("overall_score", 100))
        analysis = session_dict.get("analysis", {})
        if isinstance(analysis, dict) and "health_score" in analysis:
            return int(analysis.get("health_score", 100))
        return 100

    def _map_test_results(self, test_list: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        m = {}
        for t in test_list:
            if isinstance(t, dict) and "test_name" in t:
                m[t["test_name"]] = t
        return m

    def _compare_test_statuses(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        all_modules = set(curr_tests.keys()).union(set(prev_tests.keys()))

        for mod in all_modules:
            curr_t = curr_tests.get(mod)
            prev_t = prev_tests.get(mod)

            curr_status = curr_t.get("status", "SKIPPED") if curr_t else "UNEXECUTED"
            prev_status = prev_t.get("status", "SKIPPED") if prev_t else "UNEXECUTED"

            if curr_status == "FAILED" and prev_status != "FAILED":
                comp.new_failures.append(f"{mod} failed ({curr_t.get('summary', 'Execution error')})")
            elif curr_status != "FAILED" and prev_status == "FAILED":
                comp.resolved_failures.append(f"{mod} resolved (now {curr_status})")
            elif curr_status == "FAILED" and prev_status == "FAILED":
                comp.persistent_failures.append(f"{mod} still failing")

            if curr_status == "WARNING" and prev_status not in ["WARNING", "FAILED"]:
                comp.new_warnings.append(f"{mod} generated warning ({curr_t.get('summary', '')})")
            elif curr_status not in ["WARNING", "FAILED"] and prev_status == "WARNING":
                comp.resolved_warnings.append(f"{mod} warning resolved")

    def _compare_dns_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_dns = curr_tests.get("DNS Resolution") or curr_tests.get("Deep DNS Diagnostics")
        prev_dns = prev_tests.get("DNS Resolution") or prev_tests.get("Deep DNS Diagnostics")

        if not curr_dns or not prev_dns:
            return

        curr_dur = self._extract_duration_ms(curr_dns)
        prev_dur = self._extract_duration_ms(prev_dns)

        if curr_dur > 0 and prev_dur > 0:
            abs_delta = curr_dur - prev_dur
            pct_delta = ((curr_dur - prev_dur) / prev_dur) * 100.0

            direction, severity, exp = self._classify_latency_shift("DNS Latency", prev_dur, curr_dur, abs_delta, pct_delta)

            comp.metric_deltas.append(MetricDelta(
                metric_name="DNS Latency",
                previous_value=f"{prev_dur:.0f} ms",
                current_value=f"{curr_dur:.0f} ms",
                absolute_delta=abs_delta,
                percentage_delta=pct_delta,
                unit="ms",
                direction=direction,
                severity=severity,
                explanation=exp
            ))
            if severity in [DeltaSeverity.DEGRADED, DeltaSeverity.CRITICAL]:
                comp.changed_components.append("DNS Resolution Latency")

    def _compare_tcp_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_tcp = curr_tests.get("TCP Connectivity") or curr_tests.get("TCP Service Ports")
        prev_tcp = prev_tests.get("TCP Connectivity") or prev_tests.get("TCP Service Ports")

        if not curr_tcp or not prev_tcp:
            return

        curr_dur = self._extract_duration_ms(curr_tcp)
        prev_dur = self._extract_duration_ms(prev_tcp)

        if curr_dur > 0 and prev_dur > 0:
            abs_delta = curr_dur - prev_dur
            pct_delta = ((curr_dur - prev_dur) / prev_dur) * 100.0

            direction, severity, exp = self._classify_latency_shift("TCP Connect Time", prev_dur, curr_dur, abs_delta, pct_delta)

            comp.metric_deltas.append(MetricDelta(
                metric_name="TCP Connect Time",
                previous_value=f"{prev_dur:.0f} ms",
                current_value=f"{curr_dur:.0f} ms",
                absolute_delta=abs_delta,
                percentage_delta=pct_delta,
                unit="ms",
                direction=direction,
                severity=severity,
                explanation=exp
            ))
            if severity in [DeltaSeverity.DEGRADED, DeltaSeverity.CRITICAL]:
                comp.changed_components.append("TCP Connection Latency")

    def _compare_http_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_http = curr_tests.get("HTTP/HTTPS Endpoint Test") or curr_tests.get("Advanced HTTP/HTTPS Analysis")
        prev_http = prev_tests.get("HTTP/HTTPS Endpoint Test") or prev_tests.get("Advanced HTTP/HTTPS Analysis")

        if not curr_http or not prev_http:
            return

        curr_dur = self._extract_duration_ms(curr_http)
        prev_dur = self._extract_duration_ms(prev_http)

        if curr_dur > 0 and prev_dur > 0:
            abs_delta = curr_dur - prev_dur
            pct_delta = ((curr_dur - prev_dur) / prev_dur) * 100.0

            direction, severity, exp = self._classify_latency_shift("HTTP Response Time", prev_dur, curr_dur, abs_delta, pct_delta)

            comp.metric_deltas.append(MetricDelta(
                metric_name="HTTP Response Time",
                previous_value=f"{prev_dur:.0f} ms",
                current_value=f"{curr_dur:.0f} ms",
                absolute_delta=abs_delta,
                percentage_delta=pct_delta,
                unit="ms",
                direction=direction,
                severity=severity,
                explanation=exp
            ))
            if severity in [DeltaSeverity.DEGRADED, DeltaSeverity.CRITICAL]:
                comp.changed_components.append("HTTP Endpoint Latency")

    def _compare_cdn_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_cdn = curr_tests.get("CDN & Edge Detector")
        prev_cdn = prev_tests.get("CDN & Edge Detector")

        if not curr_cdn or not prev_cdn:
            return

        curr_p = curr_cdn.get("metrics", {}).get("cdn_provider") or "Direct / Origin"
        prev_p = prev_cdn.get("metrics", {}).get("cdn_provider") or "Direct / Origin"

        if curr_p == prev_p:
            comp.metric_deltas.append(MetricDelta(
                metric_name="CDN Provider",
                previous_value=prev_p,
                current_value=curr_p,
                unit="",
                direction=DeltaDirection.UNCHANGED,
                severity=DeltaSeverity.INFO,
                explanation=f"CDN Provider unchanged: {curr_p}"
            ))
        else:
            comp.metric_deltas.append(MetricDelta(
                metric_name="CDN Provider",
                previous_value=prev_p,
                current_value=curr_p,
                unit="",
                direction=DeltaDirection.NEW,
                severity=DeltaSeverity.INFO,
                explanation=f"CDN Provider changed: {prev_p} → {curr_p}"
            ))
            comp.changed_components.append("CDN Infrastructure Provider")

    def _compare_tls_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_tls = curr_tests.get("TLS / SSL Security Diagnostics")
        prev_tls = prev_tests.get("TLS / SSL Security Diagnostics")

        if not curr_tls or not prev_tls:
            return

        curr_days = curr_tls.get("metrics", {}).get("days_until_expiry")
        prev_days = prev_tls.get("metrics", {}).get("days_until_expiry")

        if isinstance(curr_days, (int, float)) and isinstance(prev_days, (int, float)):
            abs_delta = curr_days - prev_days
            sev = DeltaSeverity.INFO
            dir_val = DeltaDirection.UNCHANGED

            if curr_days <= DeltaThresholds.TLS_CRITICAL_DAYS:
                sev = DeltaSeverity.CRITICAL
                dir_val = DeltaDirection.DEGRADED
                exp = f"TLS certificate expiring critically soon: {curr_days:.0f} days remaining (was {prev_days:.0f} days)"
            elif curr_days <= DeltaThresholds.TLS_WARNING_DAYS:
                sev = DeltaSeverity.WARNING
                dir_val = DeltaDirection.DEGRADED
                exp = f"TLS certificate expiring soon: {curr_days:.0f} days remaining (was {prev_days:.0f} days)"
            else:
                exp = f"TLS expiry: {curr_days:.0f} days remaining (was {prev_days:.0f} days)"

            comp.metric_deltas.append(MetricDelta(
                metric_name="TLS Certificate Expiry",
                previous_value=f"{prev_days:.0f} days",
                current_value=f"{curr_days:.0f} days",
                absolute_delta=abs_delta,
                unit="days",
                direction=dir_val,
                severity=sev,
                explanation=exp
            ))
            if sev in [DeltaSeverity.WARNING, DeltaSeverity.CRITICAL]:
                comp.changed_components.append("TLS Certificate Expiry Window")

    def _compare_ping_metrics(
        self,
        curr_tests: Dict[str, Dict[str, Any]],
        prev_tests: Dict[str, Dict[str, Any]],
        comp: SessionComparison
    ):
        curr_ping = curr_tests.get("Ping Execution")
        prev_ping = prev_tests.get("Ping Execution")

        if not curr_ping or not prev_ping:
            return

        curr_loss = curr_ping.get("metrics", {}).get("packet_loss_pct", 0)
        prev_loss = prev_ping.get("metrics", {}).get("packet_loss_pct", 0)

        if isinstance(curr_loss, (int, float)) and isinstance(prev_loss, (int, float)):
            if curr_loss > prev_loss:
                comp.metric_deltas.append(MetricDelta(
                    metric_name="Ping Packet Loss",
                    previous_value=f"{prev_loss:.0f}%",
                    current_value=f"{curr_loss:.0f}%",
                    absolute_delta=curr_loss - prev_loss,
                    unit="%",
                    direction=DeltaDirection.DEGRADED,
                    severity=DeltaSeverity.WARNING if curr_loss < 20 else DeltaSeverity.CRITICAL,
                    explanation=f"Ping packet loss increased from {prev_loss:.0f}% to {curr_loss:.0f}%"
                ))
                comp.changed_components.append("Network Packet Loss")

    def _extract_duration_ms(self, test_dict: Dict[str, Any]) -> float:
        metrics = test_dict.get("metrics", {})
        if isinstance(metrics, dict):
            for k in ("duration_ms", "rtt_ms", "total_time_ms", "ttfb_ms", "latency_ms"):
                if k in metrics and isinstance(metrics[k], (int, float)) and metrics[k] > 0:
                    return float(metrics[k])
        dur_s = float(test_dict.get("duration", 0.0))
        return dur_s * 1000.0 if dur_s > 0 else 0.0

    def _classify_latency_shift(
        self,
        name: str,
        prev_ms: float,
        curr_ms: float,
        abs_delta: float,
        pct_delta: float
    ) -> Tuple[DeltaDirection, DeltaSeverity, str]:
        if pct_delta >= DeltaThresholds.LATENCY_SEVERE_PCT and abs_delta >= DeltaThresholds.LATENCY_MIN_ABSOLUTE_MS:
            return (
                DeltaDirection.DEGRADED,
                DeltaSeverity.DEGRADED,
                f"{name} degraded by +{pct_delta:.0f}% (+{abs_delta:.0f} ms)"
            )
        elif pct_delta >= DeltaThresholds.LATENCY_DEGRADATION_PCT and abs_delta >= DeltaThresholds.LATENCY_MIN_ABSOLUTE_MS:
            return (
                DeltaDirection.DEGRADED,
                DeltaSeverity.DEGRADED,
                f"{name} degraded by +{pct_delta:.0f}% (+{abs_delta:.0f} ms)"
            )
        elif pct_delta <= -30.0 and abs(abs_delta) >= DeltaThresholds.LATENCY_MIN_ABSOLUTE_MS:
            return (
                DeltaDirection.IMPROVED,
                DeltaSeverity.IMPROVED,
                f"{name} improved by {pct_delta:.0f}% ({abs_delta:.0f} ms)"
            )
        else:
            return (
                DeltaDirection.UNCHANGED,
                DeltaSeverity.INFO,
                f"{name} unchanged ({prev_ms:.0f} ms → {curr_ms:.0f} ms)"
            )

    def _finalize_comparison(self, comp: SessionComparison):
        degraded_deltas = [m for m in comp.metric_deltas if m.direction == DeltaDirection.DEGRADED]

        if comp.health_score_delta <= -DeltaThresholds.HEALTH_DEGRADED_DROP or comp.new_failures or degraded_deltas:
            comp.overall_change_status = "DEGRADED"
        elif comp.health_score_delta >= DeltaThresholds.HEALTH_IMPROVED_BOOST or comp.resolved_failures:
            comp.overall_change_status = "IMPROVED"
        else:
            comp.overall_change_status = "UNCHANGED"

        # Summary Generation
        sum_parts = []
        if comp.overall_change_status == "DEGRADED":
            sum_parts.append(f"Performance degraded (Health Score {comp.previous_health_score} → {comp.current_health_score}, Delta: {comp.health_score_delta}).")
        elif comp.overall_change_status == "IMPROVED":
            sum_parts.append(f"Performance improved (Health Score {comp.previous_health_score} → {comp.current_health_score}, Delta: +{comp.health_score_delta}).")
        else:
            sum_parts.append(f"Performance stable across sessions (Health Score {comp.current_health_score}/100).")

        if comp.new_failures:
            sum_parts.append(f"{len(comp.new_failures)} new failure(s) detected.")
        if comp.resolved_failures:
            sum_parts.append(f"{len(comp.resolved_failures)} issue(s) resolved.")
        if degraded_deltas:
            sum_parts.append(f"Degradations detected in: {', '.join(comp.changed_components)}.")

        comp.summary = " ".join(sum_parts)

        # Evidence-Based Recommendations
        recs = []
        if comp.new_failures:
            recs.append("Investigate newly failing diagnostic modules for network reachability or service outages.")
        if degraded_deltas:
            recs.append("Check intermediate network hops or edge POP routes for latency spikes.")
        for d in comp.metric_deltas:
            if d.metric_name == "TLS Certificate Expiry" and d.severity in [DeltaSeverity.WARNING, DeltaSeverity.CRITICAL]:
                recs.append("Renew TLS certificate immediately prior to expiration.")

        comp.recommendations = recs
