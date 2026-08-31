import time
import urllib.request
import urllib.error
import ssl
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from utils.logger import logger

class CustomRedirectTracker(urllib.request.HTTPRedirectHandler):
    """
    Custom HTTP Redirect Handler to capture every step in the redirect chain.
    """
    def __init__(self, max_redirects: int = 5):
        super().__init__()
        self.redirect_chain: List[Dict[str, Any]] = []
        self.max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if len(self.redirect_chain) >= self.max_redirects:
            raise urllib.error.HTTPError(req.full_url, code, f"Maximum redirect threshold ({self.max_redirects}) exceeded", headers, fp)
        
        self.redirect_chain.append({
            "status_code": code,
            "location": newurl,
            "from_url": req.full_url
        })
        return super().redirect_request(req, fp, code, msg, headers, newurl)

class AdvancedHTTPTest:
    """
    Phase 4D: Advanced HTTP Endpoint & Performance Analyzer.
    Measures urllib TTFB timing, redirect chain, headers, and CDN header indicators.
    """
    def __init__(self, use_ssl: bool = True, max_redirects: int = 5):
        self.name = "Advanced HTTP/HTTPS Analysis"
        self.use_ssl = use_ssl
        self.max_redirects = max_redirects

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname
        scheme = "https" if self.use_ssl else "http"
        port_str = f":{target_info.port}" if target_info.port not in [80, 443] else ""
        url = f"{scheme}://{hostname}{port_str}/"

        logger.info(f"Initiating Advanced HTTP Analysis for '{url}'")

        metrics: Dict[str, Any] = {
            "target_url": url,
            "final_url": url,
            "status_code": 0,
            "ttfb_ms": 0.0,
            "total_duration_ms": 0.0,
            "redirect_count": 0,
            "redirect_chain": [],
            "response_headers": {},
            "cdn_indicators": []
        }

        redirect_tracker = CustomRedirectTracker(max_redirects=self.max_redirects)
        ssl_ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(redirect_tracker, urllib.request.HTTPSHandler(context=ssl_ctx))

        req = urllib.request.Request(
            url,
            headers={"User-Agent": "NetDiagPro/1.0 (Portable Windows Diagnostic Engine)"}
        )

        req_start = time.time()

        try:
            with opener.open(req, timeout=10.0) as response:
                ttfb = round((time.time() - req_start) * 1000.0, 2)
                metrics["ttfb_ms"] = ttfb
                metrics["status_code"] = response.status
                metrics["final_url"] = response.geturl()

                # Extract response headers
                headers_dict = {k: v for k, v in response.headers.items()}
                metrics["response_headers"] = headers_dict

                # Check CDN indicators
                self._detect_cdn_indicators(headers_dict, metrics["cdn_indicators"])

                total_dur = round((time.time() - start_t) * 1000.0, 2)
                metrics["total_duration_ms"] = total_dur

                metrics["redirect_chain"] = redirect_tracker.redirect_chain
                metrics["redirect_count"] = len(redirect_tracker.redirect_chain)

                cdn_str = f" CDN Indicators: {', '.join(metrics['cdn_indicators'])}" if metrics["cdn_indicators"] else ""
                redirect_str = f" Redirects: {metrics['redirect_count']} hop(s)" if metrics["redirect_count"] > 0 else ""
                summary = f"HTTP {metrics['status_code']} OK (TTFB: {ttfb} ms, Total: {total_dur} ms).{redirect_str}{cdn_str}"

                status = TestStatus.PASS if metrics["status_code"] in [200, 204, 301, 302] else TestStatus.WARNING

                return TestResult(
                    test_name=self.name,
                    status=status,
                    start_time=start_time_str,
                    end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    duration=total_dur / 1000.0,
                    command=f"http_get({url})",
                    exit_code=0,
                    summary=summary,
                    metrics=metrics
                )

        except urllib.error.HTTPError as e:
            total_dur = round((time.time() - start_t) * 1000.0, 2)
            metrics["status_code"] = e.code
            metrics["total_duration_ms"] = total_dur
            if e.headers:
                headers_dict = {k: v for k, v in e.headers.items()}
                metrics["response_headers"] = headers_dict
                self._detect_cdn_indicators(headers_dict, metrics["cdn_indicators"])

            status = TestStatus.WARNING if e.code in [404, 401, 403] else TestStatus.FAILED
            summary = f"HTTP {e.code} ({e.reason}) after {total_dur} ms."

            return TestResult(
                test_name=self.name,
                status=status,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=total_dur / 1000.0,
                command=f"http_get({url})",
                exit_code=1,
                summary=summary,
                metrics=metrics
            )

        except Exception as e:
            total_dur = round((time.time() - start_t) * 1000.0, 2)
            metrics["total_duration_ms"] = total_dur
            logger.warning(f"Advanced HTTP Test Exception for '{url}': {e}")

            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=total_dur / 1000.0,
                command=f"http_get({url})",
                exit_code=1,
                summary=f"HTTP Request Failed: {str(e)}.",
                metrics=metrics
            )

    def _detect_cdn_indicators(self, headers: Dict[str, str], indicators: List[str]):
        """
        Safely identifies CDN header signatures without overclaiming provider identity.
        """
        lower_headers = {k.lower(): v for k, v in headers.items()}

        cdn_signatures = [
            ("cf-ray", "Cloudflare CF-RAY"),
            ("x-amz-cf-id", "Amazon CloudFront X-Amz-CF-Id"),
            ("x-served-by", "Fastly/Varnish X-Served-By"),
            ("akamai-grn", "Akamai GRN"),
            ("x-cache", "X-Cache Indicator"),
            ("via", "HTTP Via Proxy/CDN Indicator")
        ]

        for hdr, label in cdn_signatures:
            if hdr in lower_headers:
                val = lower_headers[hdr]
                indicators.append(f"{label} ({val[:30]})")
