import time
import socket
import ssl
import urllib.parse
import threading
from typing import Optional, List, Dict, Tuple, Any

from models.result_models import TestResult, TestStatus
from models.http_diagnostic_models import HttpDiagnosticResult, HttpTiming, HttpRedirectStep
from utils.ssrf_guard import SSRFGuard
from utils.target_validator import TargetValidator
from utils.logger import logger

class CurlHttpDiagnostic:
    """
    Curl-Style HTTP Diagnostic runner implementing low-level socket & HTTP protocol inspection,
    curl -v verbose tracing, curl -L redirect tracking with SSRF protection, curl -w timing breakdowns,
    and response header analysis using pure Python standard library.
    """

    MAX_REDIRECTS = 5
    MAX_RESPONSE_BODY_BYTES = 262144  # 256 KB cap

    @classmethod
    def execute(
        cls,
        target_url: str,
        method: str = "GET",
        timeout: float = 10.0,
        cancel_event: Optional[threading.Event] = None
    ) -> Tuple[HttpDiagnosticResult, TestResult]:
        """
        Executes a Curl-style HTTP diagnostic probe against the given target URL.
        Returns a tuple of (HttpDiagnosticResult, TestResult).
        """
        res = HttpDiagnosticResult(method=method, request_url=target_url, final_url=target_url)
        trace: List[str] = []
        
        start_overall = time.perf_counter()
        current_url = target_url
        method_curr = method.upper()
        if method_curr not in ("GET", "HEAD"):
            method_curr = "GET"
        res.method = method_curr

        trace.append(f"* NetDiagPro Curl-Style HTTP Diagnostic Probe")
        trace.append(f"* Initial Target URL: {target_url}")
        trace.append(f"* Method: {method_curr} | Timeout: {timeout:.1f}s")

        redirect_count = 0
        visited_urls = set()

        while True:
            if cancel_event and cancel_event.is_set():
                trace.append("* Diagnostic cancelled by operator request.")
                res.error_message = "Cancelled by operator"
                res.trace_log = trace
                res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                test_res = TestResult(
                    test_name="Curl-Style HTTP Diagnostic",
                    status=TestStatus.SKIPPED,

                    summary="Curl-style HTTP diagnostic cancelled",
                    raw_output="\n".join(trace),
                    error_output="Cancelled by operator",
                    duration=res.timing.total_ms / 1000.0,
                    metrics={"http_diagnostic": res.to_dict()}
                )
                return res, test_res

            # SSRF Check via SSRFGuard
            allow_local = (redirect_count == 0)
            is_ssrf_valid, ssrf_msg = SSRFGuard.validate_url(current_url, allow_local_explicit=allow_local)
            if not is_ssrf_valid:
                err_msg = f"SSRF Guard: Target URL '{current_url}' blocked ({ssrf_msg})"
                trace.append(f"* ERROR: {err_msg}")
                res.error_message = err_msg
                res.trace_log = trace
                res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                test_res = TestResult(
                    test_name="Curl-Style HTTP Diagnostic",
                    status=TestStatus.FAILED,
                    summary="SSRF Security Guard Blocked Target",
                    raw_output="\n".join(trace),
                    error_output=err_msg,
                    duration=res.timing.total_ms / 1000.0,
                    metrics={"http_diagnostic": res.to_dict()}
                )
                return res, test_res

            parsed = urllib.parse.urlparse(current_url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                err_msg = f"Unsupported protocol scheme '{scheme}'. Only http and https are supported."
                trace.append(f"* ERROR: {err_msg}")
                res.error_message = err_msg
                res.trace_log = trace
                res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                test_res = TestResult(
                    test_name="Curl-Style HTTP Diagnostic",
                    status=TestStatus.FAILED,
                    summary="Unsupported Protocol Scheme",
                    raw_output="\n".join(trace),
                    error_output=err_msg,
                    duration=res.timing.total_ms / 1000.0,
                    metrics={"http_diagnostic": res.to_dict()}
                )
                return res, test_res

            host = parsed.hostname or ""
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path if parsed.path else "/"
            if parsed.query:
                path += "?" + parsed.query

            visited_urls.add(current_url)
            res.final_url = current_url

            trace.append(f"* Connecting to {host}:{port} ({scheme.upper()})...")

            # 1. DNS Resolution
            dns_start = time.perf_counter()
            resolved_ip = ""
            ip_ver = "N/A"
            try:
                addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
                if not addr_info:
                    raise socket.gaierror("No addresses resolved")
                family, _, _, _, sockaddr = addr_info[0]
                resolved_ip = sockaddr[0]
                ip_ver = "IPv6" if family == socket.AF_INET6 else "IPv4"
                dns_end = time.perf_counter()
                dns_duration_ms = (dns_end - dns_start) * 1000.0
                if redirect_count == 0:
                    res.timing.dns_ms = dns_duration_ms
                res.resolved_ip = resolved_ip
                res.ip_version = ip_ver
                trace.append(f"* DNS Resolved {host} -> {resolved_ip} ({ip_ver}) [{dns_duration_ms:.1f} ms]")
            except Exception as e:
                err_msg = f"DNS resolution failed for '{host}': {e}"
                trace.append(f"* ERROR: {err_msg}")
                res.error_message = err_msg
                res.trace_log = trace
                res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                test_res = TestResult(
                    test_name="Curl-Style HTTP Diagnostic",
                    status=TestStatus.FAILED,
                    summary=f"DNS Resolution Failed for {host}",
                    raw_output="\n".join(trace),
                    error_output=err_msg,
                    duration=res.timing.total_ms / 1000.0,
                    metrics={"http_diagnostic": res.to_dict()}
                )
                return res, test_res

            # 2. TCP Connection
            tcp_start = time.perf_counter()
            raw_sock = None
            sock = None
            try:
                raw_sock = socket.socket(family, socket.SOCK_STREAM)
                raw_sock.settimeout(timeout)
                raw_sock.connect((resolved_ip, port))
                tcp_end = time.perf_counter()
                tcp_duration_ms = (tcp_end - tcp_start) * 1000.0
                if redirect_count == 0:
                    res.timing.tcp_ms = tcp_duration_ms
                trace.append(f"* Connected to {resolved_ip} port {port} [{tcp_duration_ms:.1f} ms]")
            except Exception as e:
                err_msg = f"TCP connection failed to {resolved_ip}:{port}: {e}"
                trace.append(f"* ERROR: {err_msg}")
                res.error_message = err_msg
                res.trace_log = trace
                if raw_sock:
                    raw_sock.close()
                res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                test_res = TestResult(
                    test_name="Curl-Style HTTP Diagnostic",
                    status=TestStatus.FAILED,
                    summary=f"TCP Connect Failed to {resolved_ip}:{port}",
                    raw_output="\n".join(trace),
                    error_output=err_msg,
                    duration=res.timing.total_ms / 1000.0,
                    metrics={"http_diagnostic": res.to_dict()}
                )
                return res, test_res

            # 3. TLS Handshake (if HTTPS)
            sock = raw_sock
            if scheme == "https":
                tls_start = time.perf_counter()
                try:
                    ctx = ssl.create_default_context()
                    sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                    tls_end = time.perf_counter()
                    tls_duration_ms = (tls_end - tls_start) * 1000.0
                    if redirect_count == 0:
                        res.timing.tls_ms = tls_duration_ms
                    cipher = sock.cipher()
                    cipher_str = f"{cipher[0]} ({cipher[1]})" if cipher else "Unknown"
                    trace.append(f"* TLS Handshake complete! Protocol: {sock.version()}, Cipher: {cipher_str} [{tls_duration_ms:.1f} ms]")
                except Exception as e:
                    err_msg = f"TLS handshake failed with {host}:{port}: {e}"
                    trace.append(f"* ERROR: {err_msg}")
                    res.error_message = err_msg
                    res.trace_log = trace
                    sock.close()
                    res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
                    test_res = TestResult(
                        test_name="Curl-Style HTTP Diagnostic",
                        status=TestStatus.FAILED,
                        summary=f"TLS Handshake Failed with {host}",
                        raw_output="\n".join(trace),
                        error_output=err_msg,
                        duration=res.timing.total_ms / 1000.0,
                        metrics={"http_diagnostic": res.to_dict()}
                    )
                    return res, test_res

            # 4. HTTP Request & Response Processing
            step_start = time.perf_counter()
            try:
                req_headers = {
                    "Host": host,
                    "User-Agent": "NetDiagPro/1.0.0 (Windows Portable Diagnostic Engine)",
                    "Accept": "*/*",
                    "Connection": "close"
                }
                res.request_headers = dict(req_headers)

                req_lines = [f"{method_curr} {path} HTTP/1.1"]
                for hk, hv in req_headers.items():
                    req_lines.append(f"{hk}: {hv}")
                req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8")

                trace.append(f"> {method_curr} {path} HTTP/1.1")
                for hk, hv in req_headers.items():
                    trace.append(f"> {hk}: {hv}")
                trace.append("> ")

                sock.sendall(req_bytes)

                # Read Response Status Line & Headers (Measuring TTFB)
                ttfb_start = time.perf_counter()
                header_data = bytearray()
                while b"\r\n\r\n" not in header_data:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    if not header_data:
                        ttfb_end = time.perf_counter()
                        if redirect_count == 0:
                            res.timing.ttfb_ms = (ttfb_end - ttfb_start) * 1000.0
                    header_data.extend(chunk)

                header_parts = bytes(header_data).split(b"\r\n\r\n", 1)
                header_text = header_parts[0].decode("iso-8859-1", errors="replace")
                body_initial = header_parts[1] if len(header_parts) > 1 else b""

                header_lines = header_text.split("\r\n")
                status_line = header_lines[0] if header_lines else ""
                trace.append(f"< {status_line}")

                proto = "HTTP/1.1"
                status_code = 0
                reason = ""

                status_tokens = status_line.split(" ", 2)
                if len(status_tokens) >= 2:
                    proto = status_tokens[0]
                    try:
                        status_code = int(status_tokens[1])
                    except ValueError:
                        status_code = 0
                    reason = status_tokens[2] if len(status_tokens) > 2 else ""

                res.http_version = proto
                res.status_code = status_code
                res.reason = reason

                resp_headers: Dict[str, str] = {}
                for line in header_lines[1:]:
                    if ":" in line:
                        hk, hv = line.split(":", 1)
                        hk_strip = hk.strip()
                        hv_strip = hv.strip()
                        resp_headers[hk_strip] = hv_strip
                        trace.append(f"< {hk_strip}: {hv_strip}")

                res.response_headers = resp_headers
                trace.append("< ")

                # Read Body up to MAX_RESPONSE_BODY_BYTES (Measuring Transfer Time)
                transfer_start = time.perf_counter()
                body_bytes = bytearray(body_initial)
                if method_curr != "HEAD":
                    while len(body_bytes) < cls.MAX_RESPONSE_BODY_BYTES:
                        if cancel_event and cancel_event.is_set():
                            break
                        chunk = sock.recv(8192)
                        if not chunk:
                            break
                        body_bytes.extend(chunk)

                transfer_end = time.perf_counter()
                if redirect_count == 0:
                    res.timing.transfer_ms = (transfer_end - transfer_start) * 1000.0

                sock.close()

                step_duration_ms = (time.perf_counter() - step_start) * 1000.0

                # Redirect Handling (301, 302, 303, 307, 308)
                if status_code in (301, 302, 303, 307, 308) and "Location" in resp_headers:
                    redirect_target = resp_headers["Location"].strip()
                    next_url = urllib.parse.urljoin(current_url, redirect_target)
                    
                    redirect_step = HttpRedirectStep(
                        step_index=redirect_count + 1,
                        status_code=status_code,
                        from_url=current_url,
                        to_url=next_url,
                        latency_ms=step_duration_ms
                    )
                    res.redirect_chain.append(redirect_step)

                    redirect_count += 1
                    if redirect_count > cls.MAX_REDIRECTS:
                        err_msg = f"Maximum redirect limit ({cls.MAX_REDIRECTS}) exceeded."
                        trace.append(f"* ERROR: {err_msg}")
                        res.error_message = err_msg
                        break

                    if next_url in visited_urls:
                        err_msg = f"Redirect loop detected: '{next_url}' already visited."
                        trace.append(f"* ERROR: {err_msg}")
                        res.error_message = err_msg
                        break

                    trace.append(f"* Redirect #{redirect_count} ({status_code}) -> {next_url}")
                    current_url = next_url
                    continue
                else:
                    # Final response reached
                    res.is_success = (200 <= status_code < 400)
                    break

            except Exception as e:
                err_msg = f"HTTP request failed during execution: {e}"
                trace.append(f"* ERROR: {err_msg}")
                res.error_message = err_msg
                if sock:
                    try:
                        sock.close()
                    except Exception:
                        pass
                break

        res.timing.total_ms = (time.perf_counter() - start_overall) * 1000.0
        trace.append(f"* Diagnostic Run Complete. Total duration: {res.timing.total_ms:.1f} ms")
        res.trace_log = trace

        # Construct TestResult
        status_flag = TestStatus.PASS if res.is_success else (TestStatus.FAILED if res.status_code >= 400 or res.error_message else TestStatus.PASS)
        summary_str = f"HTTP {res.status_code} {res.reason} ({res.timing.total_ms:.1f} ms)" if res.status_code else f"HTTP Failed: {res.error_message}"

        test_res = TestResult(
            test_name="Curl-Style HTTP Diagnostic",
            status=status_flag,
            summary=summary_str,
            raw_output="\n".join(trace),
            error_output=res.error_message,
            duration=res.timing.total_ms / 1000.0,
            metrics={"http_diagnostic": res.to_dict()}
        )

        return res, test_res
