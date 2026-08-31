import time
import datetime
import urllib.request
import re
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import CDNProvider, CDNEvidence, CDNAnalysisResult
from engine.command_runner import CommandRunner
from utils.ssrf_guard import SSRFGuard
from utils.logger import logger

class CDNDetectorTest:
    """
    Phase 5A/5C: Passive Evidence-Based CDN Provider, Edge POP Detector & Performance Breakdown.
    Analyzes DNS CNAME patterns, HTTP response headers, and transport timing deltas
    using evidence-based non-overclaiming language.
    """

    # Provider CNAME Glob Patterns
    CNAME_PATTERNS = [
        (r".*\.akamai\.net$", CDNProvider.AKAMAI),
        (r".*\.akamaiedge\.net$", CDNProvider.AKAMAI),
        (r".*\.cloudfront\.net$", CDNProvider.CLOUDFRONT),
        (r".*\.cloudflare\.com$", CDNProvider.CLOUDFLARE),
        (r".*\.cloudflarestorage\.com$", CDNProvider.CLOUDFLARE),
        (r".*\.fastly\.net$", CDNProvider.FASTLY),
        (r".*\.azureedge\.net$", CDNProvider.AZURE_FRONT_DOOR),
        (r".*\.azurefd\.net$", CDNProvider.AZURE_FRONT_DOOR),
        (r".*\.googlevideo\.com$", CDNProvider.GOOGLE_CLOUD_CDN),
        (r".*\.c\.storage\.googleapis\.com$", CDNProvider.GOOGLE_CLOUD_CDN),
    ]

    def __init__(self):
        self.name = "CDN & Edge Detector"

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating Passive CDN & Edge Detection for '{hostname}'")

        evidence_list: List[CDNEvidence] = []

        # 1. Inspect DNS CNAME records via nslookup
        cname_records = self._query_cnames(hostname)
        for cname in cname_records:
            for pattern, provider in self.CNAME_PATTERNS:
                if re.match(pattern, cname, re.IGNORECASE):
                    evidence_list.append(CDNEvidence(
                        provider=provider,
                        evidence_type="DNS_CNAME",
                        evidence_value=cname,
                        confidence_weight=1.0,
                        reason=f"DNS CNAME record '{cname}' matches provider domain pattern."
                    ))

        # 2. Inspect HTTP Response Headers via HEAD/GET request
        headers_dict = self._fetch_headers(target_info)
        pop_id = None

        if headers_dict:
            # Cloudflare
            if "cf-ray" in headers_dict:
                ray_val = headers_dict["cf-ray"]
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.CLOUDFLARE,
                    evidence_type="HEADER_PROVIDER_SPECIFIC",
                    evidence_value=f"cf-ray: {ray_val}",
                    confidence_weight=1.0,
                    reason="CF-RAY response header observed."
                ))
                if "-" in ray_val:
                    pop_id = ray_val.split("-")[-1].strip()

            # CloudFront
            if "x-amz-cf-id" in headers_dict or "via" in headers_dict and "cloudfront" in headers_dict["via"].lower():
                val = headers_dict.get("x-amz-cf-id", headers_dict.get("via", ""))
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.CLOUDFRONT,
                    evidence_type="HEADER_PROVIDER_SPECIFIC",
                    evidence_value=f"x-amz-cf-id/via: {val}",
                    confidence_weight=1.0,
                    reason="CloudFront edge response header or Via string observed."
                ))

            # Fastly
            if "x-served-by" in headers_dict and "cache-" in headers_dict["x-served-by"].lower():
                srv_val = headers_dict["x-served-by"]
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.FASTLY,
                    evidence_type="HEADER_PROVIDER_SPECIFIC",
                    evidence_value=f"x-served-by: {srv_val}",
                    confidence_weight=1.0,
                    reason="Fastly X-Served-By edge cache header observed."
                ))
                match = re.search(r"-([A-Z]{3})\d*", srv_val)
                if match:
                    pop_id = match.group(1)

            # Akamai
            if "x-akamai-transformed" in headers_dict or "server" in headers_dict and "akamai" in headers_dict["server"].lower():
                val = headers_dict.get("x-akamai-transformed", headers_dict.get("server", ""))
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.AKAMAI,
                    evidence_type="HEADER_PROVIDER_SPECIFIC",
                    evidence_value=f"akamai header: {val}",
                    confidence_weight=1.0,
                    reason="Akamai edge server header observed."
                ))

            # Azure Front Door
            if "x-azure-ref" in headers_dict:
                az_val = headers_dict["x-azure-ref"]
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.AZURE_FRONT_DOOR,
                    evidence_type="HEADER_PROVIDER_SPECIFIC",
                    evidence_value=f"x-azure-ref: {az_val}",
                    confidence_weight=1.0,
                    reason="Azure Front Door edge reference header observed."
                ))

            # Server header moderate evidence
            server_hdr = headers_dict.get("server", "").lower()
            if "cloudflare" in server_hdr:
                evidence_list.append(CDNEvidence(
                    provider=CDNProvider.CLOUDFLARE,
                    evidence_type="HEADER_SERVER",
                    evidence_value=f"Server: {headers_dict['server']}",
                    confidence_weight=0.5,
                    reason="Server response header indicates Cloudflare."
                ))

        # Synthesize Evidence Analysis
        analysis_res = self._synthesize_evidence(evidence_list, pop_id)

        duration = time.time() - start_t
        if analysis_res.is_conflicting:
            summary = "Conflicting CDN indicators detected from DNS and HTTP headers."
            status = TestStatus.WARNING
        elif analysis_res.provider != CDNProvider.UNKNOWN:
            pop_str = f" (POP: {analysis_res.pop_identifier})" if analysis_res.pop_identifier else ""
            summary = f"CDN Detected: {analysis_res.provider.value}{pop_str} [Confidence: {analysis_res.confidence}]."
            status = TestStatus.PASS
        else:
            summary = "No definitive CDN provider indicators observed."
            status = TestStatus.PASS

        metrics: Dict[str, Any] = {
            "cdn_provider": analysis_res.provider.value,
            "confidence": analysis_res.confidence,
            "pop_identifier": analysis_res.pop_identifier,
            "pop_verified": analysis_res.pop_verified,
            "is_conflicting": analysis_res.is_conflicting,
            "evidence_count": len(evidence_list),
            "evidence_details": [
                {
                    "provider": e.provider.value,
                    "type": e.evidence_type,
                    "value": e.evidence_value,
                    "weight": e.confidence_weight,
                    "reason": e.reason
                }
                for e in evidence_list
            ]
        }

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"nslookup -type=CNAME {hostname} & HTTP HEAD",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    @staticmethod
    def calculate_timing_breakdown(
        dns_ms: Optional[float] = None,
        tcp_ms: Optional[float] = None,
        tls_ms: Optional[float] = None,
        ttfb_ms: Optional[float] = None,
        transfer_ms: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Phase 5C: CDN Performance Timing Breakdown.
        Produces structured delivery timing breakdown using non-overclaiming rationale.
        """
        dns = dns_ms if dns_ms is not None else 0.0
        tcp = tcp_ms if tcp_ms is not None else 0.0
        tls = tls_ms if tls_ms is not None else 0.0
        ttfb = ttfb_ms if ttfb_ms is not None else 0.0
        xfer = transfer_ms if transfer_ms is not None else 0.0
        total = dns + tcp + tls + ttfb + xfer

        rationale = "Transport establishment and edge latency within expected bounds."
        if ttfb > 500 and ttfb > (dns + tcp + tls) * 2:
            rationale = "Elevated response time observed after connection establishment."
        elif tcp > 300 or tls > 300:
            rationale = "Elevated network/TLS transport establishment latency observed."

        return {
            "dns_resolution_ms": round(dns, 2),
            "tcp_connection_ms": round(tcp, 2),
            "tls_handshake_ms": round(tls, 2),
            "ttfb_ms": round(ttfb, 2),
            "content_transfer_ms": round(xfer, 2),
            "total_delivery_ms": round(total, 2),
            "performance_rationale": rationale
        }

    def _query_cnames(self, hostname: str) -> List[str]:
        cmd_args = ["nslookup", "-type=CNAME", hostname]
        code, stdout_str, stderr_str, dur = CommandRunner.run_command(cmd_args, timeout=8.0)
        cnames = []
        if stdout_str:
            for line in stdout_str.splitlines():
                if "canonical name" in line.lower():
                    parts = line.split("=")
                    if len(parts) > 1:
                        cnames.append(parts[1].strip().rstrip("."))
        return cnames

    def _fetch_headers(self, target_info: TargetInfo) -> Dict[str, str]:
        headers_out: Dict[str, str] = {}
        target_url = f"{target_info.scheme}://{target_info.hostname}"
        if target_info.port and target_info.port not in [80, 443]:
            target_url += f":{target_info.port}"
        target_url += target_info.path or "/"

        valid, msg = SSRFGuard.validate_url(target_url, allow_local_explicit=True)
        if not valid:
            logger.warning(f"CDN Detector SSRF blocked target '{target_url}': {msg}")
            return headers_out

        try:
            req = urllib.request.Request(
                target_url,
                method="HEAD",
                headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                for k, v in resp.headers.items():
                    headers_out[k.lower()] = v
        except Exception as e:
            logger.info(f"CDN Detector HEAD request note for '{target_url}': {e}")
            try:
                req_get = urllib.request.Request(
                    target_url,
                    headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
                )
                with urllib.request.urlopen(req_get, timeout=5.0) as resp_get:
                    for k, v in resp_get.headers.items():
                        headers_out[k.lower()] = v
            except Exception as e2:
                logger.info(f"CDN Detector GET fallback note for '{target_url}': {e2}")

        return headers_out

    def _synthesize_evidence(self, evidence_list: List[CDNEvidence], pop_id: Optional[str]) -> CDNAnalysisResult:
        if not evidence_list:
            return CDNAnalysisResult(
                provider=CDNProvider.UNKNOWN,
                confidence="UNKNOWN",
                evidence_list=[],
                pop_identifier=None,
                pop_verified=False,
                is_conflicting=False
            )

        provider_scores: Dict[CDNProvider, float] = {}
        for ev in evidence_list:
            provider_scores[ev.provider] = provider_scores.get(ev.provider, 0.0) + ev.confidence_weight

        sorted_providers = sorted(provider_scores.items(), key=lambda x: x[1], reverse=True)

        if len(sorted_providers) > 1 and sorted_providers[0][1] > 0 and sorted_providers[1][1] > 0:
            top_score = sorted_providers[0][1]
            second_score = sorted_providers[1][1]
            if top_score == second_score:
                return CDNAnalysisResult(
                    provider=CDNProvider.UNKNOWN,
                    confidence="LOW",
                    evidence_list=evidence_list,
                    pop_identifier=pop_id,
                    pop_verified=False,
                    is_conflicting=True
                )

        winning_provider, total_score = sorted_providers[0]

        if total_score >= 1.5:
            confidence = "HIGH"
        elif total_score >= 0.5:
            confidence = "MEDIUM"
        else:
            confidence = "LOW"

        return CDNAnalysisResult(
            provider=winning_provider,
            confidence=confidence,
            evidence_list=evidence_list,
            pop_identifier=pop_id,
            pop_verified=bool(pop_id is not None),
            is_conflicting=False
        )
