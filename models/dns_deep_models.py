import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Any, List, Optional

class ResolverType(Enum):
    SYSTEM = "SYSTEM"
    CLOUDFLARE = "CLOUDFLARE"
    GOOGLE = "GOOGLE"
    QUAD9 = "QUAD9"
    CUSTOM = "CUSTOM"

class ResolverStatus(Enum):
    SUCCESS = "SUCCESS"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    INCONSISTENT = "INCONSISTENT"
    SKIPPED = "SKIPPED"

class DNSRecordType(Enum):
    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    NS = "NS"
    MX = "MX"
    TXT = "TXT"
    SOA = "SOA"
    DNSKEY = "DNSKEY"
    DS = "DS"

@dataclass
class ResolverResult:
    """
    Result of a DNS query against a specific DNS resolver.
    """
    resolver_name: str
    resolver_address: str
    resolver_type: ResolverType = ResolverType.SYSTEM
    query_name: str = ""
    query_type: str = "A"
    status: ResolverStatus = ResolverStatus.SKIPPED
    response_time_ms: float = 0.0
    answers: List[str] = field(default_factory=list)
    canonical_name: Optional[str] = None
    ttl: Optional[int] = None
    server: str = ""
    error: Optional[str] = None
    dnssec_available: bool = False
    raw_evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resolver_name": self.resolver_name,
            "resolver_address": self.resolver_address,
            "resolver_type": self.resolver_type.value if isinstance(self.resolver_type, ResolverType) else str(self.resolver_type),
            "query_name": self.query_name,
            "query_type": self.query_type,
            "status": self.status.value if isinstance(self.status, ResolverStatus) else str(self.status),
            "response_time_ms": round(self.response_time_ms, 2),
            "answers": self.answers,
            "canonical_name": self.canonical_name,
            "ttl": self.ttl,
            "server": self.server,
            "error": self.error,
            "dnssec_available": self.dnssec_available,
            "raw_evidence": self.raw_evidence
        }

@dataclass
class DNSComparison:
    """
    Comparative summary across multiple resolvers for a query.
    """
    query_name: str = ""
    record_type: str = "A"
    resolver_results: List[ResolverResult] = field(default_factory=list)
    consistent: bool = True
    differing_answers: Dict[str, List[str]] = field(default_factory=dict)
    fastest_resolver: str = ""
    slowest_resolver: str = ""
    average_latency_ms: float = 0.0
    latency_spread_ms: float = 0.0
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query_name": self.query_name,
            "record_type": self.record_type,
            "resolver_results": [r.to_dict() for r in self.resolver_results],
            "consistent": self.consistent,
            "differing_answers": self.differing_answers,
            "fastest_resolver": self.fastest_resolver,
            "slowest_resolver": self.slowest_resolver,
            "average_latency_ms": round(self.average_latency_ms, 2),
            "latency_spread_ms": round(self.latency_spread_ms, 2),
            "summary": self.summary
        }

@dataclass
class DNSDeepAnalysis:
    """
    Complete Deep DNS Diagnostic & Resolver Comparison payload.
    """
    target: str = ""
    system_resolver: str = ""
    resolver_comparisons: List[DNSComparison] = field(default_factory=list)
    record_results: Dict[str, Any] = field(default_factory=dict)
    cname_chain: List[str] = field(default_factory=list)
    dnssec_results: Dict[str, Any] = field(default_factory=dict)
    consistency_status: str = "CONSISTENT" # "CONSISTENT", "MOSTLY_CONSISTENT", "INCONSISTENT", "UNAVAILABLE"
    primary_finding: Optional[str] = None
    confidence: str = "HIGH"
    observations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    overall_status: str = "PASS"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "system_resolver": self.system_resolver,
            "resolver_comparisons": [c.to_dict() for c in self.resolver_comparisons],
            "record_results": self.record_results,
            "cname_chain": self.cname_chain,
            "dnssec_results": self.dnssec_results,
            "consistency_status": self.consistency_status,
            "primary_finding": self.primary_finding,
            "confidence": self.confidence,
            "observations": self.observations,
            "warnings": self.warnings,
            "recommendations": self.recommendations,
            "overall_status": self.overall_status
        }
