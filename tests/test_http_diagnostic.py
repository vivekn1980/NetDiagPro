import unittest
import threading
import json
from unittest.mock import patch, MagicMock

from models.http_diagnostic_models import HttpDiagnosticResult, HttpTiming, HttpRedirectStep
from diagnostics.http_diagnostic import CurlHttpDiagnostic
from tests.curl_http_test import CurlHTTPTest
from models.result_models import TestResult, TestStatus, TargetInfo
from reports.report_data import ReportData, ReportMetadata
from reports.json_report import JSONReportGenerator
from reports.html_report import HTMLReportGenerator

class TestCurlHttpDiagnostic(unittest.TestCase):
    """
    Comprehensive offline unit test suite for Curl-Style HTTP Diagnostic capability.
    Validates timing calculations, status codes, redirects, SSRF protection,
    sensitive header redaction, cancellation, and report integration.
    """

    def test_01_http_diagnostic_models_serialization(self):
        timing = HttpTiming(dns_ms=12.5, tcp_ms=10.0, tls_ms=25.0, ttfb_ms=100.0, transfer_ms=15.0, total_ms=162.5)
        rstep = HttpRedirectStep(step_index=1, status_code=301, from_url="http://example.com", to_url="https://example.com", latency_ms=45.0)
        
        res = HttpDiagnosticResult(
            method="GET",
            request_url="http://example.com",
            final_url="https://example.com",
            status_code=200,
            reason="OK",
            request_headers={"User-Agent": "NetDiagPro", "Authorization": "Bearer secret_token_123"},
            response_headers={"Server": "nginx", "Set-Cookie": "session=secret_cookie_456"},
            redirect_chain=[rstep],
            timing=timing,
            trace_log=["> GET / HTTP/1.1", "< HTTP/1.1 200 OK"],
            is_success=True
        )

        d = res.to_dict(redact_sensitive=True)
        self.assertEqual(d["status_code"], 200)
        self.assertEqual(d["request_headers"]["Authorization"], "[REDACTED]")
        self.assertEqual(d["response_headers"]["Set-Cookie"], "[REDACTED]")
        self.assertEqual(d["timing"]["total_ms"], 162.5)
        self.assertEqual(len(d["redirect_chain"]), 1)

    def test_02_ssrf_blocked_initial_url(self):
        res, test_res = CurlHttpDiagnostic.execute("http://127.0.0.1/admin")
        self.assertFalse(res.is_success)
        self.assertTrue(len(res.error_message) > 0)
        self.assertEqual(test_res.status, TestStatus.FAILED)

    def test_03_unsupported_protocol_scheme(self):
        res, test_res = CurlHttpDiagnostic.execute("file:///C:/Windows/system32")
        self.assertFalse(res.is_success)
        self.assertIn("Unsupported", res.error_message)
        self.assertEqual(test_res.status, TestStatus.FAILED)

    def test_04_cancellation_support(self):
        cancel_evt = threading.Event()
        cancel_evt.set()
        res, test_res = CurlHttpDiagnostic.execute("https://example.com", cancel_event=cancel_evt)
        self.assertEqual(test_res.status, TestStatus.SKIPPED)
        self.assertIn("cancelled", res.error_message.lower())

    @patch("socket.getaddrinfo")
    def test_05_dns_resolution_failure(self, mock_getaddrinfo):
        mock_getaddrinfo.side_effect = Exception("Domain non-existent")
        res, test_res = CurlHttpDiagnostic.execute("https://non-existent-domain-xyz999.com")
        self.assertFalse(res.is_success)
        self.assertTrue(len(res.error_message) > 0)
        self.assertEqual(test_res.status, TestStatus.FAILED)

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_06_tcp_connection_failure(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock_inst = MagicMock()
        mock_sock_inst.connect.side_effect = Exception("Connection refused")
        mock_socket.return_value = mock_sock_inst

        res, test_res = CurlHttpDiagnostic.execute("http://example.com")
        self.assertFalse(res.is_success)
        self.assertIn("TCP connection failed", res.error_message)

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_07_successful_head_request(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_headers = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n"
        mock_sock.recv.side_effect = [resp_headers, b""]

        res, test_res = CurlHttpDiagnostic.execute("http://example.com", method="HEAD")
        self.assertTrue(res.is_success)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.method, "HEAD")
        self.assertEqual(res.response_headers.get("Server"), "nginx")

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_08_successful_get_request(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_data = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Hello World</html>"
        mock_sock.recv.side_effect = [resp_data, b""]

        res, test_res = CurlHttpDiagnostic.execute("http://example.com", method="GET")
        self.assertTrue(res.is_success)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.response_headers.get("Content-Type"), "text/html")
        self.assertIsNotNone(res.timing.ttfb_ms)

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_09_http_status_404(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_data = b"HTTP/1.1 404 Not Found\r\nServer: Apache\r\n\r\nPage Not Found"
        mock_sock.recv.side_effect = [resp_data, b""]

        res, test_res = CurlHttpDiagnostic.execute("http://example.com/missing")
        self.assertFalse(res.is_success)
        self.assertEqual(res.status_code, 404)
        self.assertEqual(res.reason, "Not Found")

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_10_http_status_403_and_429(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_403 = b"HTTP/1.1 403 Forbidden\r\nServer: Cloudflare\r\n\r\n"
        mock_sock.recv.side_effect = [resp_403, b""]
        res_403, _ = CurlHttpDiagnostic.execute("http://example.com/forbidden")
        self.assertEqual(res_403.status_code, 403)

        mock_sock.recv.side_effect = [b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\n\r\n", b""]
        res_429, _ = CurlHttpDiagnostic.execute("http://example.com/rate-limit")
        self.assertEqual(res_429.status_code, 429)

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_11_http_status_500_server_error(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_500 = b"HTTP/1.1 500 Internal Server Error\r\nServer: IIS\r\n\r\n"
        mock_sock.recv.side_effect = [resp_500, b""]
        res_500, _ = CurlHttpDiagnostic.execute("http://example.com/error")
        self.assertEqual(res_500.status_code, 500)

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_12_redirect_limit_exceeded(self, mock_socket, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_redir = b"HTTP/1.1 302 Found\r\nLocation: http://example.com/redirect\r\n\r\n"
        mock_sock.recv.side_effect = [resp_redir, b""] * 10

        res, test_res = CurlHttpDiagnostic.execute("http://example.com/start")
        self.assertIn("redirect", res.error_message.lower())

    @patch("socket.getaddrinfo")
    @patch("socket.socket")
    def test_13_ssrf_blocked_in_redirect_chain(self, mock_socket, mock_getaddrinfo):
        def addrinfo_side_effect(host, *args, **kwargs):
            if "127.0.0.1" in str(host):
                return [(2, 1, 6, '', ('127.0.0.1', 80))]
            return [(2, 1, 6, '', ('93.184.216.34', 80))]
        mock_getaddrinfo.side_effect = addrinfo_side_effect
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock

        resp_ssrf = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/internal-admin\r\n\r\n"
        mock_sock.recv.side_effect = [resp_ssrf, b""]

        res, test_res = CurlHttpDiagnostic.execute("http://example.com/ssrf-jump")
        self.assertFalse(res.is_success)
        self.assertIn("SSRF Guard", res.error_message)


    def test_14_curl_http_test_wrapper(self):
        tinfo = TargetInfo(raw_input="https://example.com", hostname="example.com", scheme="https", path="/", is_valid=True)
        test_mod = CurlHTTPTest(timeout=5.0)
        
        with patch.object(CurlHttpDiagnostic, "execute") as mock_exec:
            res_obj = HttpDiagnosticResult(method="GET", request_url="https://example.com/", status_code=200, is_success=True)
            mock_test_res = TestResult(test_name="Curl-Style HTTP Diagnostic", status=TestStatus.PASS, summary="HTTP 200 OK", duration=0.05, metrics={"http_diagnostic": res_obj.to_dict()})
            mock_exec.return_value = (res_obj, mock_test_res)

            res = test_mod.execute(tinfo)
            self.assertEqual(res.status, TestStatus.PASS)
            self.assertEqual(res.test_name, "Curl-Style HTTP Diagnostic")

    def test_15_json_report_integration(self):
        res_obj = HttpDiagnosticResult(
            method="GET",
            request_url="https://example.com/",
            final_url="https://example.com/",
            status_code=200,
            reason="OK",
            timing=HttpTiming(dns_ms=5.0, tcp_ms=10.0, total_ms=50.0),
            trace_log=["> GET / HTTP/1.1", "< HTTP/1.1 200 OK"]
        )
        t_res = TestResult(test_name="Curl-Style HTTP Diagnostic", status=TestStatus.PASS, summary="HTTP 200 OK", duration=0.05, metrics={"http_diagnostic": res_obj.to_dict()})
        
        rep_data = ReportData(
            metadata=ReportMetadata(report_id="test-id-123", generated_timestamp="2026-08-30 10:00:00"),
            target={"hostname": "example.com"},
            analysis={"health_score": 100},
            test_results=[t_res.to_dict()]
        )

        json_out = JSONReportGenerator.generate(rep_data)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["metadata"]["report_id"], "test-id-123")
        self.assertTrue(any(t["test_name"] == "Curl-Style HTTP Diagnostic" for t in parsed["tests"]))

    def test_16_html_report_integration(self):
        res_obj = HttpDiagnosticResult(
            method="GET",
            request_url="https://example.com/",
            final_url="https://example.com/",
            status_code=200,
            reason="OK",
            timing=HttpTiming(dns_ms=5.0, tcp_ms=10.0, total_ms=50.0),
            trace_log=["> GET / HTTP/1.1", "< HTTP/1.1 200 OK"]
        )
        t_res = TestResult(test_name="Curl-Style HTTP Diagnostic", status=TestStatus.PASS, summary="HTTP 200 OK", duration=0.05, metrics={"http_diagnostic": res_obj.to_dict()})

        rep_data = ReportData(
            metadata=ReportMetadata(report_id="test-id-123", generated_timestamp="2026-08-30 10:00:00"),
            target={"hostname": "example.com"},
            analysis={"health_score": 100},
            test_results=[t_res.to_dict()]
        )

        html_out = HTMLReportGenerator.generate(rep_data)
        self.assertIn("CURL-STYLE HTTP DIAGNOSTIC", html_out)
        self.assertIn("Timing Breakdown", html_out)

if __name__ == "__main__":
    unittest.main()
