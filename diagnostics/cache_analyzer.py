import time
import datetime
import urllib.request
from typing import Dict, Any, List, Optional, Tuple
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import CacheStatus, CacheAnalysisResult
from utils.ssrf_guard import SSRFGuard
from utils.logger import logger

class CacheAnalyzerTest:
    """
    Phase 5B: Passive Cache Behavior Diagnostic Module.
    Inspects Cache-Control, Age, ETag, Last-Modified, Vary, Expires, X-Cache,
    CF-Cache-Status using provider-priority parsing rules without assuming
    absence of Age equals CACHE_MISS.
    """

    def __init__(self, enable_sampling: bool = False):
        self.name = "CDN Cache Diagnostics"
        self.enable_sampling = enable_sampling

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        logger.info(f"Initiating Cache Behavior Diagnostics for '{target_info.hostname}'")

        headers_dict = self._fetch_headers(target_info)
        analysis_res = self._analyze_cache_headers(headers_dict)

        # Optional repeated GET sampling (max 2 requests) if explicitly enabled
        samples_done = 0
        if self.enable_sampling and analysis_res.status == CacheStatus.UNKNOWN:
            analysis_res, samples_done = self._perform_sampling(target_info, analysis_res)

        duration = time.time() - start_t

        summary = f"Cache Status: {analysis_res.status.value} (Evidence: '{analysis_res.evidence_header}: {analysis_res.evidence_value}')."
        status = TestStatus.PASS

        metrics: Dict[str, Any] = {
            "cache_status": analysis_res.status.value,
            "evidence_header": analysis_res.evidence_header,
            "evidence_value": analysis_res.evidence_value,
            "cache_control": analysis_res.cache_control,
            "age_seconds": analysis_res.age_seconds,
            "etag": analysis_res.etag,
            "last_modified": analysis_res.last_modified,
            "sample_requests_performed": samples_done
        }

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command="HTTP HEAD Cache Header Inspection",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    def _fetch_headers(self, target_info: TargetInfo) -> Dict[str, str]:
        headers_out: Dict[str, str] = {}
        target_url = f"{target_info.scheme}://{target_info.hostname}"
        if target_info.port and target_info.port not in [80, 443]:
            target_url += f":{target_info.port}"
        target_url += target_info.path or "/"

        # SSRF Guard validation
        valid, msg = SSRFGuard.validate_url(target_url, allow_local_explicit=True)
        if not valid:
            logger.warning(f"Cache Analyzer SSRF blocked target '{target_url}': {msg}")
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
            logger.info(f"Cache Analyzer HEAD request note for '{target_url}': {e}")
            try:
                req_get = urllib.request.Request(
                    target_url,
                    headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
                )
                with urllib.request.urlopen(req_get, timeout=5.0) as resp_get:
                    for k, v in resp_get.headers.items():
                        headers_out[k.lower()] = v
            except Exception as e2:
                logger.info(f"Cache Analyzer GET fallback note for '{target_url}': {e2}")

        return headers_out

    def _analyze_cache_headers(self, headers: Dict[str, str]) -> CacheAnalysisResult:
        if not headers:
            return CacheAnalysisResult(
                status=CacheStatus.UNKNOWN,
                evidence_header="None",
                evidence_value="No headers returned"
            )

        cc = headers.get("cache-control", "")
        etag = headers.get("etag", "")
        lm = headers.get("last-modified", "")
        age_str = headers.get("age", "")
        age_val = None
        if age_str.isdigit():
            age_val = int(age_str)

        # 1. Cloudflare Provider Specific Priority Header
        if "cf-cache-status" in headers:
            cf_val = headers["cf-cache-status"].upper()
            if cf_val in ["HIT", "REVALIDATED"]:
                return CacheAnalysisResult(
                    status=CacheStatus.HIT,
                    evidence_header="cf-cache-status",
                    evidence_value=headers["cf-cache-status"],
                    cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
                )
            elif cf_val in ["MISS", "EXPIRED", "BYPASS", "DYNAMIC"]:
                return CacheAnalysisResult(
                    status=CacheStatus.MISS,
                    evidence_header="cf-cache-status",
                    evidence_value=headers["cf-cache-status"],
                    cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
                )

        # 2. X-Cache Priority Header
        if "x-cache" in headers:
            xc_val = headers["x-cache"].lower()
            if "hit" in xc_val:
                return CacheAnalysisResult(
                    status=CacheStatus.HIT,
                    evidence_header="x-cache",
                    evidence_value=headers["x-cache"],
                    cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
                )
            elif "miss" in xc_val:
                return CacheAnalysisResult(
                    status=CacheStatus.MISS,
                    evidence_header="x-cache",
                    evidence_value=headers["x-cache"],
                    cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
                )

        # 3. Standard Age Header
        if age_val is not None and age_val > 0:
            return CacheAnalysisResult(
                status=CacheStatus.HIT,
                evidence_header="age",
                evidence_value=f"{age_val} seconds",
                cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
            )

        # 4. Ambiguous or missing cache state -> CACHE_UNKNOWN (never force MISS simply due to absent Age!)
        return CacheAnalysisResult(
            status=CacheStatus.UNKNOWN,
            evidence_header="cache-control",
            evidence_value=cc if cc else "No explicit cache indicator header",
            cache_control=cc, age_seconds=age_val, etag=etag, last_modified=lm
        )

    def _perform_sampling(self, target_info: TargetInfo, initial_res: CacheAnalysisResult) -> Tuple[CacheAnalysisResult, int]:
        """
        Controlled repeated GET sampling (max 2 requests) to detect Age progression or ETag stability.
        """
        target_url = f"{target_info.scheme}://{target_info.hostname}"
        if target_info.port and target_info.port not in [80, 443]:
            target_url += f":{target_info.port}"
        target_url += target_info.path or "/"

        samples_done = 0
        for i in range(2):
            try:
                req = urllib.request.Request(
                    target_url,
                    headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
                )
                with urllib.request.urlopen(req, timeout=4.0) as resp:
                    samples_done += 1
                    sub_headers = {k.lower(): v for k, v in resp.headers.items()}
                    sub_res = self._analyze_cache_headers(sub_headers)
                    if sub_res.status != CacheStatus.UNKNOWN:
                        sub_res.sample_requests_performed = samples_done
                        return sub_res, samples_done
            except Exception:
                break
            time.sleep(0.2)

        initial_res.sample_requests_performed = samples_done
        return initial_res, samples_done
