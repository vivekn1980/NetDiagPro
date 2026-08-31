import time
import ssl
import socket
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from utils.logger import logger

class TLSAnalyzerTest:
    """
    Phase 4C: Native Python SSL/TLS Certificate and Security Protocol Inspector.
    Enforces strict certificate verification (CERT_REQUIRED) and ISO-8601 UTC date handling.
    """

    def __init__(self, port: int = 443):
        self.name = "TLS / SSL Security Diagnostics"
        self.port = port

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating TLS Security Diagnostics for '{hostname}:{self.port}'")

        metrics: Dict[str, Any] = {
            "protocol_version": "",
            "cipher_name": "",
            "cipher_bits": 0,
            "cert_subject": "",
            "cert_issuer": "",
            "valid_from": "",
            "valid_to": "",
            "days_until_expiry": 0,
            "subject_alt_names": [],
            "hostname_verified": False,
            "revocation_check": "NOT_CHECKED",
            "failure_reason": ""
        }

        # Setup strict SSL context with CERT_REQUIRED and hostname matching
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        try:
            with socket.create_connection((hostname, self.port), timeout=5.0) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    metrics["protocol_version"] = ssock.version()
                    cipher_info = ssock.cipher()
                    if cipher_info:
                        metrics["cipher_name"] = cipher_info[0]
                        metrics["cipher_bits"] = cipher_info[2]

                    cert = ssock.getpeercert()
                    if cert:
                        metrics["hostname_verified"] = True
                        self._extract_cert_details(cert, metrics)

                    duration = time.time() - start_t
                    days = metrics["days_until_expiry"]
                    summary = f"TLS Verified ({metrics['protocol_version']}, {metrics['cipher_name']}). Cert CN: '{metrics['cert_subject']}', Expires in {days} day(s)."
                    status = TestStatus.PASS if days > 14 else TestStatus.WARNING

                    return TestResult(
                        test_name=self.name,
                        status=status,
                        start_time=start_time_str,
                        end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        duration=duration,
                        command=f"ssl_handshake({hostname}:{self.port})",
                        exit_code=0,
                        summary=summary,
                        metrics=metrics
                    )

        except ssl.SSLCertVerificationError as e:
            duration = time.time() - start_t
            err_msg = str(e)
            metrics["failure_reason"] = "CERT_TRUST_FAILURE" if "verify failed" in err_msg.lower() else "HOSTNAME_MISMATCH"
            if "expired" in err_msg.lower():
                metrics["failure_reason"] = "CERTIFICATE_EXPIRED"

            logger.warning(f"TLS Certificate Verification Error for '{hostname}': {err_msg}")
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                command=f"ssl_handshake({hostname}:{self.port})",
                exit_code=1,
                summary=f"TLS Certificate Verification Failed: {metrics['failure_reason']} ({err_msg}).",
                metrics=metrics
            )

        except ssl.SSLError as e:
            duration = time.time() - start_t
            metrics["failure_reason"] = "TLS_HANDSHAKE_FAILURE"
            logger.warning(f"TLS Handshake Error for '{hostname}': {e}")
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                command=f"ssl_handshake({hostname}:{self.port})",
                exit_code=1,
                summary=f"TLS Handshake Failed: {str(e)}.",
                metrics=metrics
            )

        except Exception as e:
            duration = time.time() - start_t
            metrics["failure_reason"] = "CONNECTION_FAILED"
            logger.warning(f"TLS Socket Connection Error for '{hostname}': {e}")
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                command=f"ssl_handshake({hostname}:{self.port})",
                exit_code=1,
                summary=f"Could not establish TCP connection to port {self.port}: {str(e)}.",
                metrics=metrics
            )

    def _extract_cert_details(self, cert: Dict[str, Any], metrics: Dict[str, Any]):
        """
        Extracts Subject CN, Issuer, SANs, and computes UTC ISO-8601 validity dates.
        """
        # Subject CN
        subject = cert.get("subject", ())
        for item in subject:
            for key, val in item:
                if key == "commonName":
                    metrics["cert_subject"] = val

        # Issuer CN
        issuer = cert.get("issuer", ())
        for item in issuer:
            for key, val in item:
                if key == "organizationName" or key == "commonName":
                    metrics["cert_issuer"] = val

        # Subject Alt Names (SAN)
        san_tuples = cert.get("subjectAltName", ())
        metrics["subject_alt_names"] = [val for typ, val in san_tuples if typ == "DNS"]

        # Validity Timestamps in UTC ISO-8601 format (e.g., "May 27 23:59:59 2026 GMT")
        not_before_str = cert.get("notBefore", "")
        not_after_str = cert.get("notAfter", "")

        if not_after_str:
            try:
                # SSL date format: "MMM DD HH:MM:SS YYYY %Z"
                naive_dt = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                utc_dt = naive_dt.replace(tzinfo=datetime.timezone.utc)
                metrics["valid_to"] = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

                now_utc = datetime.datetime.now(datetime.timezone.utc)
                delta = utc_dt - now_utc
                metrics["days_until_expiry"] = delta.days
            except Exception as e:
                logger.warning(f"Failed to parse SSL notAfter date '{not_after_str}': {e}")

        if not_before_str:
            try:
                naive_dt = datetime.datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z")
                utc_dt = naive_dt.replace(tzinfo=datetime.timezone.utc)
                metrics["valid_from"] = utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception as e:
                pass
