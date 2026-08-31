import datetime
import ssl
import time
import urllib.request
import urllib.error
from typing import Dict, Any, Tuple, List
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo

class HTTPTest(BaseTest):
    """
    HTTP/HTTPS connectivity and response metrics collector using Python standard library.
    """
    def __init__(self, timeout: float = 10.0):
        super().__init__(name="HTTP/HTTPS Endpoint Test")
        self.timeout = timeout

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_time = time.time()

        if not target_info.is_valid or not target_info.hostname:
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=0.0,
                command="",
                summary="Invalid target for HTTP/HTTPS test.",
                warnings=["Target validation failed prior to execution."]
            )

        # Construct target URL
        scheme = target_info.scheme or "https"
        port_suffix = f":{target_info.port}" if target_info.port not in (80, 443) else ""
        url = f"{scheme}://{target_info.hostname}{port_suffix}{target_info.path}"

        headers_dict: Dict[str, str] = {}
        cdn_headers: Dict[str, str] = {}
        tls_info: Dict[str, str] = {}
        status_code: int = 0
        final_url: str = url
        error_msg: str = ""
        warnings: List[str] = []
        recommendations: List[str] = []

        # SSL context creation allowing standard verification with fallback
        ssl_ctx = ssl.create_default_context()

        req = urllib.request.Request(
            url,
            headers={"User-Agent": "NetDiagPro-DiagnosticTool/1.0"}
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ssl_ctx) as response:
                duration = time.time() - start_time
                status_code = response.status
                final_url = response.url
                
                # Extract headers
                for k, v in response.headers.items():
                    headers_dict[k.lower()] = v
                    if k.lower() in ("cf-ray", "x-amz-cf-id", "x-cache", "via", "x-served-by", "server-timing", "x-edge-location"):
                        cdn_headers[k.lower()] = v

        except urllib.error.HTTPError as e:
            duration = time.time() - start_time
            status_code = e.code
            final_url = e.url
            for k, v in e.headers.items():
                headers_dict[k.lower()] = v
                if k.lower() in ("cf-ray", "x-amz-cf-id", "x-cache", "via", "x-served-by", "server-timing", "x-edge-location"):
                    cdn_headers[k.lower()] = v
            error_msg = f"HTTP Error {e.code}: {e.reason}"

        except urllib.error.URLError as e:
            duration = time.time() - start_time
            status_code = 0
            error_msg = f"URL Error: {e.reason}"
            warnings.append(error_msg)

        except Exception as e:
            duration = time.time() - start_time
            status_code = 0
            error_msg = f"HTTP Connection Exception: {str(e)}"
            warnings.append(error_msg)

        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Collect TLS cipher information if HTTPS
        if scheme == "https" and status_code > 0:
            try:
                conn = ssl_ctx.wrap_socket(
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM),
                    server_hostname=target_info.hostname
                )
                conn.settimeout(5.0)
                conn.connect((target_info.hostname, target_info.port))
                cipher_info = conn.cipher()
                tls_version = conn.version()
                if cipher_info:
                    tls_info["cipher_name"] = cipher_info[0]
                    tls_info["tls_version"] = tls_version
                conn.close()
            except Exception:
                pass

        metrics: Dict[str, Any] = {
            "requested_url": url,
            "final_url": final_url,
            "status_code": status_code,
            "response_time_ms": round(duration * 1000, 2),
            "server": headers_dict.get("server", "Unknown"),
            "content_type": headers_dict.get("content-type", "Unknown"),
            "cache_control": headers_dict.get("cache-control", "None"),
            "via": headers_dict.get("via", "None"),
            "age": headers_dict.get("age", "None"),
            "cdn_headers": cdn_headers,
            "tls_info": tls_info,
            "all_headers": headers_dict
        }

        # Status determination
        if status_code in (200, 201, 202, 204, 301, 302, 307, 308):
            status = TestStatus.PASS
            summary = f"HTTP {status_code} OK | Response time: {metrics['response_time_ms']} ms | Server: {metrics['server']}"
        elif 400 <= status_code < 600:
            status = TestStatus.WARNING
            summary = f"HTTP {status_code} ({error_msg or 'Client/Server Error'}) | Response time: {metrics['response_time_ms']} ms"
            warnings.append(f"Endpoint returned HTTP status {status_code}.")
            recommendations.append("Check API route, endpoint permissions, or server application status.")
        else:
            status = TestStatus.FAILED
            summary = f"HTTP Connection Failed: {error_msg}"
            recommendations.append("Verify host web server service is running and firewall permits HTTP/HTTPS inbound traffic.")

        # Build clean formatted raw output string
        raw_out_lines = [
            f"GET {url}",
            f"Status: {status_code}",
            f"Response Time: {metrics['response_time_ms']} ms",
            "Headers:"
        ]
        for hk, hv in headers_dict.items():
            raw_out_lines.append(f"  {hk}: {hv}")
        if tls_info:
            raw_out_lines.append(f"TLS Info: {tls_info.get('tls_version', 'Unknown')} ({tls_info.get('cipher_name', 'Unknown')})")

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=end_time_str,
            duration=duration,
            command=f"GET {url}",
            exit_code=0 if status == TestStatus.PASS else 1,
            raw_output="\n".join(raw_out_lines),
            error_output=error_msg,
            summary=summary,
            warnings=warnings,
            recommendations=recommendations,
            metrics=metrics
        )
