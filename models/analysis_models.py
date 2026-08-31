from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional

class RulePriority(Enum):
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class ConfidenceLevel(Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

class RootCauseCategory(Enum):
    DNS_ISSUE = "DNS_ISSUE"
    NETWORK_REACHABILITY = "NETWORK_REACHABILITY"
    PACKET_LOSS = "PACKET_LOSS"
    HIGH_LATENCY = "HIGH_LATENCY"
    TCP_CONNECTIVITY = "TCP_CONNECTIVITY"
    PORT_UNREACHABLE = "PORT_UNREACHABLE"
    TLS_ISSUE = "TLS_ISSUE"
    HTTP_SERVICE = "HTTP_SERVICE"
    HTTP_CLIENT_ERROR = "HTTP_CLIENT_ERROR"
    HTTP_SERVER_ERROR = "HTTP_SERVER_ERROR"
    ORIGIN_PERFORMANCE = "ORIGIN_PERFORMANCE"
    CDN_CACHE = "CDN_CACHE"
    ROUTING = "ROUTING"
    LOCAL_NETWORK_CONFIGURATION = "LOCAL_NETWORK_CONFIGURATION"
    
    # Phase 5 Extensions
    CDN_MISCONFIGURATION = "CDN_MISCONFIGURATION"
    CDN_CACHE_MISS_PENALTY = "CDN_CACHE_MISS_PENALTY"
    WAF_BLOCK = "WAF_BLOCK"
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    ORIGIN_LATENCY = "ORIGIN_LATENCY"
    OTT_MANIFEST_SYNTAX_ERROR = "OTT_MANIFEST_SYNTAX_ERROR"
    OTT_VARIANT_UNREACHABLE = "OTT_VARIANT_UNREACHABLE"
    OTT_ABR_MISCONFIGURATION = "OTT_ABR_MISCONFIGURATION"
    OTT_DRM_SIGNALING_MISSING = "OTT_DRM_SIGNALING_MISSING"
    UNKNOWN = "UNKNOWN"

@dataclass
class Observation:
    category: str
    statement: str
    test_name: str
    evidence_data: Dict[str, Any] = field(default_factory=dict)
    is_anomaly: bool = False

@dataclass
class Inference:
    statement: str
    confidence: ConfidenceLevel
    supporting_observations: List[Observation] = field(default_factory=list)

@dataclass
class Recommendation:
    priority: Severity
    action: str
    reason: str
    evidence: str

@dataclass
class Finding:
    title: str
    severity: Severity
    category: RootCauseCategory
    priority: RulePriority
    observations: List[Observation]
    inference: Inference
    possible_causes: List[str] = field(default_factory=list)
    recommendations: List[Recommendation] = field(default_factory=list)

@dataclass
class DiagnosticAnalysis:
    overall_status: str              # HEALTHY, DEGRADED, FAULTY
    health_score: int                 # 0 to 100
    primary_finding: Optional[Finding]
    findings: List[Finding]
    observations: List[Observation]
    inferences: List[Inference]
    recommendations: List[Recommendation]
    root_cause_categories: List[RootCauseCategory]
    confidence: ConfidenceLevel
    analyzed_tests_count: int
    timestamp: str
    sub_scores: Dict[str, Any] = field(default_factory=dict)
