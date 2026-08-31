from typing import List, Dict, Any, Optional
from models.root_cause_models import RemediationStep
from models.incident_models import IncidentAssessment, IncidentCategory, IncidentSeverity

class RemediationEngine:
    """
    Sub-Phase 6G Actionable Remediation Engine.
    Generates safe, prioritized remediation plans (P1, P2, P3) backed by concrete diagnostic evidence.
    """

    @staticmethod
    def generate_plan(
        primary_category: IncidentCategory,
        primary_title: str,
        primary_confidence: str,
        assessment: Optional[IncidentAssessment] = None,
        causal_nodes: Optional[List[Any]] = None
    ) -> List[RemediationStep]:
        plan: List[RemediationStep] = []

        cat_val = primary_category.value if isinstance(primary_category, IncidentCategory) else str(primary_category)

        # -------------------------------------------------------------
        # 1. DNS Remediation
        # -------------------------------------------------------------
        if cat_val == "DNS" or "DNS" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Compare and temporarily test public DNS resolvers (e.g., Cloudflare 1.1.1.1 or Google 8.8.8.8) on local network adapter.",
                reason="System DNS resolver latency is significantly higher than public resolver benchmarks.",
                expected_effect="Reduce domain name resolution latency by up to 75%.",
                verification_step="Re-run Deep DNS Diagnostics to compare resolver response times.",
                category="DNS"
            ))
            plan.append(RemediationStep(
                priority="P2",
                action="Inspect local router/gateway DNS proxy service and clear local operating system DNS cache.",
                reason="Local DNS caching proxy may be experiencing high load or stale entries.",
                expected_effect="Flush stale or corrupt local DNS lookup entries.",
                verification_step="Execute `ipconfig /flushdns` in command prompt.",
                category="DNS"
            ))

        # -------------------------------------------------------------
        # 2. Network Reachability Remediation
        # -------------------------------------------------------------
        elif cat_val == "NETWORK" or "Reachability" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Verify physical network link cable/Wi-Fi connection and default gateway IP reachability.",
                reason="DNS, Ping, and TCP probes failed to establish outbound socket connections.",
                expected_effect="Restore basic IP-level layer 3 network connectivity.",
                verification_step="Execute `ping <gateway_ip>` to verify local router link.",
                category="NETWORK"
            ))
            plan.append(RemediationStep(
                priority="P2",
                action="Check local network adapter DHCP IP lease status and subnet mask configuration.",
                reason="Local endpoint may lack valid IP assignment or default gateway route.",
                expected_effect="Ensure endpoint receives valid network configuration.",
                verification_step="Execute `ipconfig /renew` to verify IP lease renewal.",
                category="NETWORK"
            ))

        # -------------------------------------------------------------
        # 3. HTTP Availability / 503 Remediation
        # -------------------------------------------------------------
        elif cat_val == "HTTP" and ("503" in primary_title or "Availability" in primary_title):
            plan.append(RemediationStep(
                priority="P1",
                action="Inspect target application server status, backend service process health, and load balancer upstream pools.",
                reason="TCP/TLS transport is healthy, but server returned HTTP 503 Service Unavailable.",
                expected_effect="Restore backend application capacity to accept client web requests.",
                verification_step="Re-run HTTP/HTTPS Endpoint Test to verify HTTP 200 OK status.",
                category="HTTP"
            ))
            plan.append(RemediationStep(
                priority="P2",
                action="Check origin server CPU/RAM utilization and web server connection queue limits.",
                reason="Server-side resource exhaustion may cause transient 503 capacity drops.",
                expected_effect="Prevent application thread exhaustion under peak load.",
                verification_step="Inspect web server access and error log metrics.",
                category="HTTP"
            ))

        # -------------------------------------------------------------
        # 4. HTTP Resource Path / 404 Remediation
        # -------------------------------------------------------------
        elif cat_val == "HTTP" and ("404" in primary_title or "Path" in primary_title):
            plan.append(RemediationStep(
                priority="P1",
                action="Verify target URL request path syntax, file name spelling, and web server routing rules.",
                reason="Network transport is operational, but target path returned HTTP 404 Not Found.",
                expected_effect="Direct request to valid existing web resource.",
                verification_step="Test request path directly in web browser or curl.",
                category="HTTP"
            ))

        # -------------------------------------------------------------
        # 5. TLS / SSL Security Remediation
        # -------------------------------------------------------------
        elif cat_val == "TLS" or "TLS" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Renew expiring TLS certificate or update server SAN domain name list to match target hostname.",
                reason="TLS handshake failed or certificate expiration warning triggered.",
                expected_effect="Ensure valid cryptographic trust relationship for HTTPS clients.",
                verification_step="Re-run TLS Security Diagnostics to verify validity period and SAN list.",
                category="TLS"
            ))
            plan.append(RemediationStep(
                priority="P2",
                action="Verify intermediate CA chain certificates on origin web server.",
                reason="Missing intermediate CA certificates prevent clients from building trust chain.",
                expected_effect="Ensure full CA trust path verification across standard client root stores.",
                verification_step="Check TLS chain completeness using TLS Security Diagnostics.",
                category="TLS"
            ))

        # -------------------------------------------------------------
        # 6. WAF / Access Policy Remediation
        # -------------------------------------------------------------
        elif cat_val == "WAF" or "WAF" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Check client IP address against security gateway access policy, GeoIP filters, and rate rules.",
                reason="HTTP 403/406 response and WAF challenge signatures observed while network transport is healthy.",
                expected_effect="Identify security rule blocking legitimate client requests.",
                verification_step="Inspect security gateway audit logs for client IP block events.",
                category="WAF"
            ))

        # -------------------------------------------------------------
        # 7. Rate Limiting Remediation
        # -------------------------------------------------------------
        elif cat_val == "RATE_LIMIT" or "Rate" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Reduce client request burst concurrency and respect server `Retry-After` header directives.",
                reason="Target endpoint returned HTTP 429 Too Many Requests rate-limiting response.",
                expected_effect="Allow client request queue to clear without triggering automatic throttle thresholds.",
                verification_step="Monitor API request rate metrics and HTTP response codes.",
                category="RATE_LIMIT"
            ))

        # -------------------------------------------------------------
        # 8. DDoS / Traffic Pressure Remediation
        # -------------------------------------------------------------
        elif cat_val == "SECURITY" or "DDoS" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Notify upstream network provider or DDoS protection service to analyze edge traffic volume.",
                reason="Simultaneous 429/503 errors and elevated latency spikes suggest traffic pressure symptoms.",
                expected_effect="Mitigate volumetric or protocol overload at network edge.",
                verification_step="Review edge DDoS mitigation dashboard telemetry.",
                category="SECURITY"
            ))

        # -------------------------------------------------------------
        # 9. Path MTU Remediation
        # -------------------------------------------------------------
        elif cat_val == "MTU" or "MTU" in primary_title:
            plan.append(RemediationStep(
                priority="P1",
                action="Adjust local interface MTU or ensure network routers allow ICMP Type 3 Code 4 (Fragmentation Needed) messages.",
                reason="Path MTU bottleneck causes packet drops when Don't Fragment (DF) flag is set.",
                expected_effect="Prevent IP packet fragmentation and retransmission delays.",
                verification_step="Re-run Path MTU Diagnostics with DF probes.",
                category="MTU"
            ))

        # -------------------------------------------------------------
        # 10. OTT / DRM Remediation
        # -------------------------------------------------------------
        elif cat_val in ["OTT", "DRM"] or "OTT" in primary_title or "DRM" in primary_title:
            if "DRM" in primary_title or cat_val == "DRM":
                plan.append(RemediationStep(
                    priority="P1",
                    action="Verify PSSH and KEYFORMAT metadata tags in HLS/DASH manifest and check DRM license key server accessibility.",
                    reason="Manifest parsed successfully but DRM encryption signaling or key acquisition failed.",
                    expected_effect="Enable client player decryption engine to acquire stream keys.",
                    verification_step="Inspect manifest `#EXT-X-KEY` / `<ContentProtection>` tags.",
                    category="DRM"
                ))
            else:
                plan.append(RemediationStep(
                    priority="P1",
                    action="Validate HLS `#EXTM3U` syntax and master/variant playlist stream URLs.",
                    reason="OTT manifest parser encountered syntax error or unreachable variant stream playlist.",
                    expected_effect="Allow video player to select valid ABR ladder quality variant.",
                    verification_step="Re-run OTT Manifest & DRM Diagnostics.",
                    category="OTT"
                ))

        # -------------------------------------------------------------
        # 11. General / Healthy Default Fallback
        # -------------------------------------------------------------
        else:
            plan.append(RemediationStep(
                priority="P3",
                action="Continue routine network monitoring and maintain periodic baseline diagnostic checks.",
                reason="All core diagnostic modules operating within normal parameters.",
                expected_effect="Ensure early detection of subtle performance shifts.",
                verification_step="Schedule periodic automated diagnostic checks.",
                category="GENERAL"
            ))

        return plan
