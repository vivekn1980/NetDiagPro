import time
import datetime
import urllib.request
import re
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import WAFClassification, WAFAnalysisResult
from utils.ssrf_guard import SSRFGuard
from utils.logger import logger

class WAFDetectorTest:
    """
    Phase 5D: Passive Evidence-Based WAF & Rate Limit Indicator Module.
    Analyzes HTTP 403, 406, 429, 503 status codes and response headers/challenge pages
    using non-overclaiming classifications. Never claims WAF from a 403 alone.
    """

    def __init__(self):
        self.name = "WAF & Rate Limit Diagnostics"

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        logger.info(f"Initiating WAF & Rate Limit Diagnostics for '{target_info.hostname}'")

        status_code, headers_dict, body_snippet = self._fetch_response(target_info)
        analysis_res = self._analyze_waf_signatures(status_code, headers_dict, body_snippet)

        duration = time.time() - start_t

        if analysis_res.classification != WAFClassification.UNKNOWN:
            summary = f"WAF/Access Indicator: {analysis_res.classification.value} (Status {status_code}, Indicator: '{analysis_res.matched_indicator}')."
            status = TestStatus.WARNING if analysis_res.classification in [WAFClassification.WAF_INDICATOR, WAFClassification.CHALLENGE_INDICATOR] else TestStatus.PASS
        else:
            summary = f"No explicit WAF or rate-limiting indicators observed (HTTP {status_code})."
            status = TestStatus.PASS

        metrics: Dict[str, Any] = {
            "waf_classification": analysis_res.classification.value,
            "status_code": status_code,
            "matched_indicator": analysis_res.matched_indicator,
            "provider_hint": analysis_res.provider_hint,
            "summary": analysis_res.summary
        }

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command="HTTP Request Signature Inspection",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    def _fetch_response(self, target_info: TargetInfo) -> tuple[int, Dict[str, str], str]:
        target_url = f"{target_info.scheme}://{target_info.hostname}"
        if target_info.port and target_info.port not in [80, 443]:
            target_url += f":{target_info.port}"
        target_url += target_info.path or "/"

        valid, msg = SSRFGuard.validate_url(target_url, allow_local_explicit=True)
        if not valid:
            logger.warning(f"WAF Detector SSRF blocked target '{target_url}': {msg}")
            return 0, {}, ""

        status_code = 0
        headers_dict: Dict[str, str] = {}
        body_snippet = ""

        try:
            req = urllib.request.Request(
                target_url,
                headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                status_code = resp.getcode()
                for k, v in resp.headers.items():
                    headers_dict[k.lower()] = v
                content = resp.read(2048)  # Read small 2 KB snippet for challenge signatures
                body_snippet = content.decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as he:
            status_code = he.code
            for k, v in he.headers.items():
                headers_dict[k.lower()] = v
            try:
                content = he.read(2048)
                body_snippet = content.decode("utf-8", errors="ignore")
            except Exception:
                pass
        except Exception as e:
            logger.info(f"WAF Detector request note for '{target_url}': {e}")

        return status_code, headers_dict, body_snippet

    def _analyze_waf_signatures(self, status_code: int, headers: Dict[str, str], body_snippet: str) -> WAFAnalysisResult:
        if status_code == 0:
            return WAFAnalysisResult(
                classification=WAFClassification.UNKNOWN,
                status_code=0,
                matched_indicator="None",
                summary="Unable to connect to HTTP endpoint."
            )

        body_lower = body_snippet.lower()
        server_hdr = headers.get("server", "").lower()

        # 1. Challenge Page Signatures
        if "cf-challenge" in body_lower or "captcha" in body_lower or "just a moment..." in body_lower:
            return WAFAnalysisResult(
                classification=WAFClassification.CHALLENGE_INDICATOR,
                status_code=status_code,
                matched_indicator="Cloudflare/CAPTCHA challenge page signature in body",
                provider_hint="Cloudflare",
                summary="Security challenge page returned by edge provider."
            )

        # 2. Rate-Limiting Signatures (429 or Retry-After header)
        if status_code == 429 or "retry-after" in headers or "x-ratelimit-remaining" in headers:
            retry_after = headers.get("retry-after", "N/A")
            return WAFAnalysisResult(
                classification=WAFClassification.RATE_LIMIT_INDICATOR,
                status_code=status_code,
                matched_indicator=f"HTTP 429 or Retry-After header ({retry_after})",
                summary="Rate-limiting throttle response observed from server/edge."
            )

        # 3. Explicit WAF Headers or WAF Error Signatures
        if "x-istart-waf" in headers or "x-amz-waf-action" in headers or "incap_ses" in headers.get("set-cookie", ""):
            return WAFAnalysisResult(
                classification=WAFClassification.WAF_INDICATOR,
                status_code=status_code,
                matched_indicator="Explicit WAF response header observed",
                summary="WAF security filter response header detected."
            )

        # 4. HTTP 403 Forbidden Analysis (Requires WAF header/body clue to claim WAF!)
        if status_code == 403:
            if "cloudflare" in server_hdr or "imperva" in server_hdr or "access denied" in body_lower or "web application firewall" in body_lower:
                return WAFAnalysisResult(
                    classification=WAFClassification.WAF_INDICATOR,
                    status_code=403,
                    matched_indicator=f"HTTP 403 Forbidden with security header/body signature ({server_hdr})",
                    provider_hint=server_hdr,
                    summary="Access forbidden with security provider headers."
                )
            else:
                # 403 without WAF evidence -> ACCESS_BLOCK_INDICATOR (never overclaim WAF!)
                return WAFAnalysisResult(
                    classification=WAFClassification.ACCESS_BLOCK_INDICATOR,
                    status_code=403,
                    matched_indicator="HTTP 403 Forbidden (No explicit WAF headers)",
                    summary="HTTP 403 Forbidden returned; access denied by target server policy."
                )

        # 5. HTTP 406 Not Acceptable or HTTP 503 Service Unavailable
        if status_code in [406, 503]:
            if "waf" in body_lower or "blocked" in body_lower or "incapsula" in body_lower:
                return WAFAnalysisResult(
                    classification=WAFClassification.WAF_INDICATOR,
                    status_code=status_code,
                    matched_indicator=f"HTTP {status_code} with security block text",
                    summary=f"HTTP {status_code} returned with security block content."
                )

        return WAFAnalysisResult(
            classification=WAFClassification.UNKNOWN,
            status_code=status_code,
            matched_indicator="None",
            summary="Standard HTTP response without WAF security indicators."
        )
