import datetime
import time
import urllib.parse
from typing import Optional

from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo
from diagnostics.http_diagnostic import CurlHttpDiagnostic
from utils.logger import logger

class CurlHTTPTest(BaseTest):
    """
    Curl-Style HTTP Diagnostic test module wrapping CurlHttpDiagnostic engine execution.
    Inspects verbose connection traces (curl -v), redirects (curl -L), response headers (curl -I),
    and millisecond timing breakdowns (curl -w).
    """

    def __init__(self, timeout: float = 10.0, method: str = "GET"):
        super().__init__(name="Curl-Style HTTP Diagnostic")
        self.timeout = timeout
        self.method = method

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if not target_info.is_valid or not target_info.hostname:
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=0.0,
                command="",
                summary="Invalid target for Curl-Style HTTP test.",
                warnings=["Target validation failed prior to execution."]
            )

        scheme = target_info.scheme or "https"
        port_suffix = f":{target_info.port}" if target_info.port not in (80, 443) else ""
        url = f"{scheme}://{target_info.hostname}{port_suffix}{target_info.path}"

        logger.info(f"Initiating Curl-Style HTTP Diagnostic for '{url}' (Method: {self.method})")
        http_diag_res, test_res = CurlHttpDiagnostic.execute(url, method=self.method, timeout=self.timeout)
        test_res.start_time = start_time_str
        test_res.end_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        return test_res

