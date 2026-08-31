from typing import List, Dict, Any, Optional, Tuple
from models.result_models import TestResult, TestStatus
from models.incident_models import IncidentAssessment, EvidenceItem, RootCauseCandidate
from models.root_cause_models import CausalNode, CausalEdge, CausalRelationship, EvidenceStrength

class CausalRuleMatrix:
    """
    Deterministic rule-based causal matrix for constructing causal nodes and weighted edges
    across DNS, TLS, HTTP, CDN, WAF, Rate Limit, DDoS, MTU, OTT/DRM, and Historical layers.
    """

    @staticmethod
    def evaluate_causal_graph(
        results: List[TestResult],
        assessment: Optional[IncidentAssessment],
        evidence: List[EvidenceItem]
    ) -> Tuple[List[CausalNode], List[CausalEdge]]:
        nodes: List[CausalNode] = []
        edges: List[CausalEdge] = []
        node_map: Dict[str, CausalNode] = {}

        def get_or_create_node(node_id: str, category: str, title: str, description: str, observed: str, severity: str = "INFO", strength: EvidenceStrength = EvidenceStrength.MODERATE) -> CausalNode:
            if node_id not in node_map:
                node = CausalNode(
                    node_id=node_id,
                    category=category,
                    title=title,
                    description=description,
                    observed=observed,
                    severity=severity,
                    evidence_strength=strength
                )
                node_map[node_id] = node
                nodes.append(node)
            return node_map[node_id]

        # -------------------------------------------------------------
        # 1. Rule Group A — DNS Causality
        # -------------------------------------------------------------
        dns_deep = next((r for r in results if r.test_name == "Deep DNS Diagnostics"), None)
        dns_res = next((r for r in results if r.test_name == "DNS Resolution"), None)

        if dns_deep and dns_deep.metrics:
            m = dns_deep.metrics
            comparisons = m.get("resolver_comparisons", [])
            comp_a = next((c for c in comparisons if c.get("record_type") == "A"), None) if comparisons else None

            if comp_a:
                r_list = comp_a.get("resolver_results", [])
                sys_r = next((r for r in r_list if r.get("resolver_name") == "System"), None)
                pub_lats = [r.get("response_time_ms", 0.0) for r in r_list if r.get("resolver_name") != "System" and r.get("status") == "SUCCESS"]

                if sys_r and pub_lats:
                    sys_lat = sys_r.get("response_time_ms", 0.0)
                    pub_avg = sum(pub_lats) / len(pub_lats)

                    if sys_lat >= 150.0 and sys_lat >= (pub_avg * 2.5):
                        n_dns = get_or_create_node(
                            "node-dns-sys", "DNS", "System DNS Resolver Degradation",
                            "Configured system DNS resolver latency is significantly higher than public benchmarks.",
                            f"System DNS: {sys_lat:.0f} ms vs Public Avg: {pub_avg:.0f} ms",
                            "WARNING", EvidenceStrength.VERY_STRONG
                        )
                        n_delay = get_or_create_node(
                            "node-dns-delay", "DNS", "Name Resolution Delay",
                            "Elevated initial domain lookup time.",
                            f"{sys_lat:.0f} ms lookup overhead",
                            "WARNING", EvidenceStrength.STRONG
                        )
                        n_http = get_or_create_node(
                            "node-http-ttfb", "HTTP", "Application Response Time Slowdown",
                            "Increased time-to-first-byte (TTFB) experienced by client.",
                            "Elevated initial page load latency",
                            "WARNING", EvidenceStrength.MODERATE
                        )

                        edges.append(CausalEdge(
                            source_node=n_dns.node_id, target_node=n_delay.node_id,
                            relationship=CausalRelationship.CAUSES, weight=0.9,
                            explanation="System DNS resolver latency directly delays hostname resolution."
                        ))
                        edges.append(CausalEdge(
                            source_node=n_delay.node_id, target_node=n_http.node_id,
                            relationship=CausalRelationship.CONTRIBUTES_TO, weight=0.7,
                            explanation="Name resolution delay increases overall HTTP initial connection latency."
                        ))

        # -------------------------------------------------------------
        # 2. Rule Group B — TLS Causality
        # -------------------------------------------------------------
        tls_res = next((r for r in results if "TLS" in r.test_name), None)
        if tls_res:
            raw_t = (tls_res.summary or "") + " " + (tls_res.raw_output or "")
            if tls_res.status == TestStatus.FAILED or "expired" in raw_t.lower() or "mismatch" in raw_t.lower():
                n_cert = get_or_create_node(
                    "node-tls-cert", "TLS", "TLS Certificate Configuration Error",
                    "TLS certificate is expired or hostname SAN does not match target.",
                    tls_res.summary, "ERROR", EvidenceStrength.VERY_STRONG
                )
                n_hs = get_or_create_node(
                    "node-tls-hs", "TLS", "TLS Handshake Failure",
                    "Outbound TLS/SSL security negotiation failed.",
                    "Connection aborted during TLS handshake", "ERROR", EvidenceStrength.STRONG
                )
                n_avail = get_or_create_node(
                    "node-http-avail", "HTTP", "HTTPS Service Availability Outage",
                    "Application endpoint unreachable via HTTPS.",
                    "HTTPS request failed due to TLS security abort", "ERROR", EvidenceStrength.STRONG
                )

                edges.append(CausalEdge(
                    source_node=n_cert.node_id, target_node=n_hs.node_id,
                    relationship=CausalRelationship.CAUSES, weight=0.95,
                    explanation="Invalid or expired TLS certificate causes immediate client handshake rejection."
                ))
                edges.append(CausalEdge(
                    source_node=n_hs.node_id, target_node=n_avail.node_id,
                    relationship=CausalRelationship.RESULTS_IN, weight=0.95,
                    explanation="TLS handshake failure prevents HTTPS protocol session establishment."
                ))

        # -------------------------------------------------------------
        # 3. Rule Group C — HTTP Causality (503 vs 404)
        # -------------------------------------------------------------
        http_res = next((r for r in results if "HTTP" in r.test_name), None)
        tcp_res = next((r for r in results if "TCP" in r.test_name), None)

        if http_res:
            raw_h = (http_res.raw_output or "") + " " + (http_res.summary or "")
            tcp_ok = tcp_res and tcp_res.status == TestStatus.PASS

            if "503" in raw_h:
                n_503 = get_or_create_node(
                    "node-http-503", "HTTP", "HTTP 503 Service Unavailable",
                    "Target web server or backend service pool returned 503 error.",
                    "HTTP/1.1 503 Service Unavailable", "ERROR", EvidenceStrength.VERY_STRONG
                )
                if tcp_ok:
                    n_tcp = get_or_create_node(
                        "node-tcp-ok", "TCP", "Transport Connectivity Healthy",
                        "TCP handshake succeeded to target IP:port.",
                        "TCP port open", "INFO", EvidenceStrength.STRONG
                    )
                    edges.append(CausalEdge(
                        source_node=n_tcp.node_id, target_node=n_503.node_id,
                        relationship=CausalRelationship.CORRELATES_WITH, weight=0.8,
                        explanation="TCP transport connectivity is healthy, confirming error is an application/server-side availability issue."
                    ))

            elif "404" in raw_h:
                n_404 = get_or_create_node(
                    "node-http-404", "HTTP", "HTTP 404 Not Found",
                    "Specified resource or path does not exist on target web server.",
                    "HTTP/1.1 404 Not Found", "WARNING", EvidenceStrength.VERY_STRONG
                )
                if tcp_ok:
                    n_tcp = get_or_create_node(
                        "node-tcp-ok", "TCP", "Transport Connectivity Healthy",
                        "TCP transport is operational.",
                        "TCP port open", "INFO", EvidenceStrength.STRONG
                    )
                    edges.append(CausalEdge(
                        source_node=n_tcp.node_id, target_node=n_404.node_id,
                        relationship=CausalRelationship.UNRELATED, weight=0.0,
                        explanation="HTTP 404 is a client path/URI configuration issue and does NOT indicate a transport network failure."
                    ))

        # -------------------------------------------------------------
        # 4. Rule Group D — Path MTU Causality
        # -------------------------------------------------------------
        mtu_res = next((r for r in results if "MTU" in r.test_name), None)
        if mtu_res and (mtu_res.status in [TestStatus.WARNING, TestStatus.FAILED] or "PMTU" in mtu_res.summary):
            n_pmtu = get_or_create_node(
                "node-mtu-pmtu", "MTU", "Path MTU Bottleneck / Fragmentation Drop",
                "Intermediate router drops packets exceeding PMTU with Don't Fragment (DF) flag set.",
                mtu_res.summary, "WARNING", EvidenceStrength.STRONG
            )
            n_frag = get_or_create_node(
                "node-mtu-frag", "MTU", "IP Packet Fragmentation",
                "Outbound packets required fragmentation across intermediate link.",
                "PMTU < 1450 bytes", "WARNING", EvidenceStrength.MODERATE
            )
            n_tcp_perf = get_or_create_node(
                "node-tcp-perf", "TCP", "TCP Throughput Degradation",
                "Packet retransmissions caused by fragmentation drop.",
                "Retransmission overhead", "WARNING", EvidenceStrength.MODERATE
            )

            edges.append(CausalEdge(
                source_node=n_pmtu.node_id, target_node=n_frag.node_id,
                relationship=CausalRelationship.CAUSES, weight=0.85,
                explanation="Sub-optimal PMTU forces IP packet fragmentation."
            ))
            edges.append(CausalEdge(
                source_node=n_frag.node_id, target_node=n_tcp_perf.node_id,
                relationship=CausalRelationship.CONTRIBUTES_TO, weight=0.75,
                explanation="Packet fragmentation increases retransmissions and reduces effective TCP throughput."
            ))

        # -------------------------------------------------------------
        # 5. Rule Group E — OTT & DRM Causality
        # -------------------------------------------------------------
        ott_res = next((r for r in results if "OTT" in r.test_name or "Manifest" in r.test_name), None)
        seg_res = next((r for r in results if "Segment" in r.test_name), None)

        if ott_res and ott_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            raw_ott = (ott_res.summary or "") + " " + (ott_res.raw_output or "")
            if "DRM" in raw_ott or "KEYFORMAT" in raw_ott:
                n_drm = get_or_create_node(
                    "node-ott-drm", "DRM", "OTT DRM License & Signaling Failure",
                    "DRM PSSH / Keyformat tags missing or license server unreachable.",
                    ott_res.summary, "ERROR", EvidenceStrength.VERY_STRONG
                )
                n_play = get_or_create_node(
                    "node-ott-playback", "OTT", "Media Playback Initialization Abort",
                    "Client media engine failed to decrypt stream.",
                    "DRM key acquisition failed", "ERROR", EvidenceStrength.STRONG
                )
                edges.append(CausalEdge(
                    source_node=n_drm.node_id, target_node=n_play.node_id,
                    relationship=CausalRelationship.CAUSES, weight=0.9,
                    explanation="Missing DRM license signaling prevents client media player initialization."
                ))
            else:
                n_man = get_or_create_node(
                    "node-ott-man", "OTT", "OTT HLS/DASH Manifest Syntax Error",
                    "Master or variant playlist manifest failed validation.",
                    ott_res.summary, "WARNING", EvidenceStrength.VERY_STRONG
                )
                n_var = get_or_create_node(
                    "node-ott-var", "OTT", "Variant Stream Selection Failure",
                    "Client ABR engine unable to parse stream variants.",
                    "Manifest parse failure", "WARNING", EvidenceStrength.STRONG
                )
                edges.append(CausalEdge(
                    source_node=n_man.node_id, target_node=n_var.node_id,
                    relationship=CausalRelationship.CAUSES, weight=0.9,
                    explanation="Manifest syntax error prevents variant ladder selection."
                ))

        if seg_res and seg_res.status in [TestStatus.WARNING, TestStatus.FAILED]:
            n_seg = get_or_create_node(
                "node-ott-seg", "OTT", "Media Segment Chunk Download Bottleneck",
                "High latency or HTTP errors downloading video segment chunks.",
                seg_res.summary, "WARNING", EvidenceStrength.STRONG
            )
            n_stall = get_or_create_node(
                "node-ott-stall", "OTT", "ABR Video Buffer Stall",
                "Media player buffer depletion during playback.",
                "Segment chunk fetch timeout", "WARNING", EvidenceStrength.MODERATE
            )
            edges.append(CausalEdge(
                source_node=n_seg.node_id, target_node=n_stall.node_id,
                relationship=CausalRelationship.CAUSES, weight=0.85,
                explanation="Media segment download delays lead directly to buffer starvation and playback stalling."
            ))

        return nodes, edges
