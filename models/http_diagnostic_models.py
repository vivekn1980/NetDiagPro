import datetime
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional
from reports.utils.redaction import SensitiveDataRedactor

@dataclass
class HttpTiming:
    dns_ms: Optional[float] = None
    tcp_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    transfer_ms: Optional[float] = None
    total_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dns_ms": round(self.dns_ms, 2) if self.dns_ms is not None else None,
            "tcp_ms": round(self.tcp_ms, 2) if self.tcp_ms is not None else None,
            "tls_ms": round(self.tls_ms, 2) if self.tls_ms is not None else None,
            "ttfb_ms": round(self.ttfb_ms, 2) if self.ttfb_ms is not None else None,
            "transfer_ms": round(self.transfer_ms, 2) if self.transfer_ms is not None else None,
            "total_ms": round(self.total_ms, 2)
        }

@dataclass
class HttpRedirectStep:
    step_index: int
    status_code: int
    from_url: str
    to_url: str
    latency_ms: float

    def to_dict(self, redact_sensitive: bool = False, target_host: str = "") -> Dict[str, Any]:
        from_out = SensitiveDataRedactor.redact_text(self.from_url, target_host) if redact_sensitive else self.from_url
        to_out = SensitiveDataRedactor.redact_text(self.to_url, target_host) if redact_sensitive else self.to_url
        return {
            "step_index": self.step_index,
            "status_code": self.status_code,
            "from_url": from_out,
            "to_url": to_out,
            "latency_ms": round(self.latency_ms, 2)
        }

@dataclass
class HttpDiagnosticResult:
    method: str = "GET"
    request_url: str = ""
    final_url: str = ""
    status_code: int = 0
    reason: str = ""
    http_version: str = "HTTP/1.1"
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    redirect_chain: List[HttpRedirectStep] = field(default_factory=list)
    timing: HttpTiming = field(default_factory=HttpTiming)
    trace_log: List[str] = field(default_factory=list)
    is_success: bool = False
    error_message: str = ""
    ip_version: str = "N/A"
    resolved_ip: str = ""

    def to_dict(self, redact_sensitive: bool = False, target_host: str = "") -> Dict[str, Any]:
        req_headers_out = {}
        for k, v in self.request_headers.items():
            if redact_sensitive and k.lower() in ("authorization", "cookie", "set-cookie", "x-api-key", "bearer"):
                req_headers_out[k] = "[REDACTED]"
            elif redact_sensitive:
                req_headers_out[k] = SensitiveDataRedactor.redact_text(v, target_host)
            else:
                req_headers_out[k] = v

        resp_headers_out = {}
        for k, v in self.response_headers.items():
            if redact_sensitive and k.lower() in ("set-cookie", "authorization"):
                resp_headers_out[k] = "[REDACTED]"
            elif redact_sensitive:
                resp_headers_out[k] = SensitiveDataRedactor.redact_text(v, target_host)
            else:
                resp_headers_out[k] = v

        trace_out = []
        for line in self.trace_log:
            if redact_sensitive:
                trace_out.append(SensitiveDataRedactor.redact_text(line, target_host))
            else:
                trace_out.append(line)

        req_url_out = SensitiveDataRedactor.redact_text(self.request_url, target_host) if redact_sensitive else self.request_url
        final_url_out = SensitiveDataRedactor.redact_text(self.final_url, target_host) if redact_sensitive else self.final_url
        resolved_ip_out = SensitiveDataRedactor.redact_text(self.resolved_ip, target_host) if redact_sensitive else self.resolved_ip

        return {
            "method": self.method,
            "request_url": req_url_out,
            "final_url": final_url_out,
            "status_code": self.status_code,
            "reason": self.reason,
            "http_version": self.http_version,
            "request_headers": req_headers_out,
            "response_headers": resp_headers_out,
            "redirect_chain": [r.to_dict(redact_sensitive, target_host) for r in self.redirect_chain],
            "timing": self.timing.to_dict(),
            "trace_log": trace_out,
            "is_success": self.is_success,
            "error_message": self.error_message,
            "ip_version": self.ip_version,
            "resolved_ip": resolved_ip_out
        }
