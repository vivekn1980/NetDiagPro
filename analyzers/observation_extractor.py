from typing import List, Dict, Any
from models.result_models import TestResult, TestStatus
from models.analysis_models import Observation

class ObservationExtractor:
    """
    Extracts factual, evidence-backed observations from Phase 1-5 TestResult objects.
    Does not make speculative inferences.
    """

    @staticmethod
    def extract_observations(results: List[TestResult]) -> List[Observation]:
        observations: List[Observation] = []

        for r in results:
            name = r.test_name
            status = r.status
            metrics = r.metrics or {}

            if name == "Target Validation":
                is_anomaly = (status == TestStatus.FAILED)
                obs_text = f"Target '{metrics.get('hostname', 'unknown')}' validation result: {r.summary}"
                observations.append(Observation(
                    category="TARGET",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name in ["DNS Resolution", "Advanced DNS Analysis"]:
                is_anomaly = (status != TestStatus.PASS)
                resolved_ips = metrics.get("resolved_ips", []) or metrics.get("A", [])
                dns_server = metrics.get("dns_server", "System Default")
                if resolved_ips:
                    obs_text = f"DNS server '{dns_server}' resolved {len(resolved_ips)} address(es): {', '.join(resolved_ips[:3])}."
                else:
                    obs_text = f"DNS resolution failed via server '{dns_server}'."

                observations.append(Observation(
                    category="DNS",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "Ping Execution":
                loss = metrics.get("packet_loss_pct", 100.0)
                avg_lat = metrics.get("avg_latency_ms")
                is_anomaly = (status != TestStatus.PASS)

                if loss == 100.0 or metrics.get("packets_received", 0) == 0:
                    obs_text = "ICMP Ping had 100% packet loss (Host unreachable)."
                elif loss > 0.0:
                    obs_text = f"ICMP Ping experienced {loss:.0f}% packet loss with average latency {avg_lat} ms."
                else:
                    obs_text = f"ICMP Ping succeeded with 0% packet loss and average latency {avg_lat} ms."

                observations.append(Observation(
                    category="REACHABILITY",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "TCP Connectivity":
                connected = metrics.get("connected", False)
                port = metrics.get("port", 443)
                host = metrics.get("host", "")
                conn_time = metrics.get("connection_time_ms", 0.0)
                err = metrics.get("error", "")

                is_anomaly = not connected
                if connected:
                    obs_text = f"TCP socket connection to {host}:{port} succeeded in {conn_time} ms."
                else:
                    obs_text = f"TCP connection to {host}:{port} failed ({err or 'Connection refused or timed out'})."

                observations.append(Observation(
                    category="TCP",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "TCP Service Ports Diagnostics":
                open_cnt = metrics.get("open_ports_count", 0)
                probed_cnt = metrics.get("probed_ports_count", 0)
                obs_text = f"TCP service ports probe: {open_cnt}/{probed_cnt} open port(s) accepted connections."
                observations.append(Observation(
                    category="TCP",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=(status == TestStatus.FAILED)
                ))

            elif name in ["HTTP/HTTPS Endpoint Test", "Advanced HTTP/HTTPS Analysis"]:
                status_code = metrics.get("status_code", 0)
                resp_time = metrics.get("response_time_ms", 0.0) or metrics.get("total_duration_ms", 0.0)
                server = metrics.get("server", "Unknown")
                url = metrics.get("requested_url", "") or metrics.get("target_url", "")

                is_anomaly = not (200 <= status_code < 400)
                if status_code > 0:
                    obs_text = f"HTTP endpoint '{url}' returned status {status_code} in {resp_time} ms."
                else:
                    obs_text = f"HTTP request to '{url}' failed to connect or time out."

                observations.append(Observation(
                    category="HTTP",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "TLS / SSL Security Diagnostics":
                reason = metrics.get("failure_reason", "")
                verified = metrics.get("hostname_verified", False)
                subject = metrics.get("cert_subject", "Unknown")
                is_anomaly = (status == TestStatus.FAILED or reason != "")

                if verified and not reason:
                    obs_text = f"TLS handshake verified certificate for '{subject}' ({metrics.get('protocol_version', '')})."
                else:
                    obs_text = f"TLS security check failed: {reason or r.summary}"

                observations.append(Observation(
                    category="Security",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "Path MTU & Fragmentation Diagnostics":
                pmtu = metrics.get("ipv4_pmtu_bytes", 0)
                obs_text = f"IPv4 Path MTU observed at {pmtu} bytes."
                observations.append(Observation(
                    category="Local Network",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=(pmtu < 1500 and pmtu > 0)
                ))

            elif name in ["Traceroute", "Route Quality Diagnostics"]:
                hops = metrics.get("hop_count", 0) or metrics.get("total_hops", 0)
                reached = metrics.get("final_destination_reached", False) or metrics.get("destination_reached", False)
                is_anomaly = not reached
                obs_text = f"Route tracing analyzed {hops} hop(s)."

                observations.append(Observation(
                    category="ROUTING",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name in ["Local Network Configuration", "Proxy & Local Interface Diagnostics"]:
                active_cnt = metrics.get("active_adapters_count", 0) or len(metrics.get("active_adapters", []))
                is_anomaly = (active_cnt == 0)
                obs_text = f"Local network configuration has {active_cnt} active adapter(s)."

                observations.append(Observation(
                    category="LOCAL_CONFIG",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            # Phase 5 Extensions
            elif name == "CDN & Edge Detector":
                prov = metrics.get("cdn_provider", "Unknown CDN Provider")
                pop = metrics.get("pop_identifier", "")
                pop_str = f" (POP: {pop})" if pop else ""
                obs_text = f"CDN provider evidence indicates '{prov}'{pop_str} [Confidence: {metrics.get('confidence', '')}]."
                observations.append(Observation(
                    category="CDN",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=metrics.get("is_conflicting", False)
                ))

            elif name == "CDN Cache Diagnostics":
                cache_st = metrics.get("cache_status", "CACHE_UNKNOWN")
                ev_hdr = metrics.get("evidence_header", "")
                obs_text = f"CDN Cache behavior evaluated as {cache_st} (Evidence: {ev_hdr})."
                observations.append(Observation(
                    category="Cache",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=(cache_st == "CACHE_MISS")
                ))

            elif name == "WAF & Rate Limit Diagnostics":
                waf_cls = metrics.get("waf_classification", "UNKNOWN")
                st_code = metrics.get("status_code", 0)
                is_anomaly = waf_cls in ["WAF_INDICATOR", "RATE_LIMIT_INDICATOR", "CHALLENGE_INDICATOR"]
                obs_text = f"WAF/Access diagnostic evaluated as {waf_cls} (Status {st_code})."
                observations.append(Observation(
                    category="WAF",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=is_anomaly
                ))

            elif name == "Defensive DDoS & Overload Symptom Analyzer":
                symptom = metrics.get("symptom_observed", False)
                obs_text = f"Defensive DDoS symptom analysis: {'Symptoms observed' if symptom else 'No symptoms observed'}."
                observations.append(Observation(
                    category="WAF",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=symptom
                ))

            elif name == "OTT Manifest & DRM Diagnostics":
                fmt = metrics.get("format", "Generic OTT")
                drm_list = metrics.get("drm_systems", [])
                drm_str = f" [DRM: {', '.join(drm_list)}]" if drm_list else " [Clear-key]"
                obs_text = f"OTT manifest parsed as {fmt}{drm_str}."
                observations.append(Observation(
                    category="OTT",
                    statement=obs_text,
                    test_name=name,
                    evidence_data=metrics,
                    is_anomaly=(status == TestStatus.FAILED)
                ))

        return observations
