from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional

class CDNProvider(Enum):
    AKAMAI = "Akamai"
    CLOUDFLARE = "Cloudflare"
    CLOUDFRONT = "Amazon CloudFront"
    FASTLY = "Fastly"
    AZURE_FRONT_DOOR = "Azure Front Door"
    GOOGLE_CLOUD_CDN = "Google Cloud CDN"
    UNKNOWN = "Unknown CDN Provider"

class CacheStatus(Enum):
    HIT = "CACHE_HIT"
    MISS = "CACHE_MISS"
    UNKNOWN = "CACHE_UNKNOWN"

class WAFClassification(Enum):
    WAF_INDICATOR = "WAF_INDICATOR"
    RATE_LIMIT_INDICATOR = "RATE_LIMIT_INDICATOR"
    ACCESS_BLOCK_INDICATOR = "ACCESS_BLOCK_INDICATOR"
    CHALLENGE_INDICATOR = "CHALLENGE_INDICATOR"
    UNKNOWN = "UNKNOWN"

@dataclass
class CDNEvidence:
    provider: CDNProvider
    evidence_type: str        # DNS_CNAME, HEADER_SERVER, HEADER_VIA, HEADER_PROVIDER_SPECIFIC, HEADER_CACHE
    evidence_value: str
    confidence_weight: float   # 1.0 = strong, 0.5 = moderate, 0.2 = weak
    reason: str

@dataclass
class CDNAnalysisResult:
    provider: CDNProvider
    confidence: str            # HIGH, MEDIUM, LOW, UNKNOWN
    evidence_list: List[CDNEvidence] = field(default_factory=list)
    pop_identifier: Optional[str] = None
    pop_verified: bool = False
    is_conflicting: bool = False

@dataclass
class CacheAnalysisResult:
    status: CacheStatus
    evidence_header: str
    evidence_value: str
    cache_control: str = ""
    age_seconds: Optional[int] = None
    etag: str = ""
    last_modified: str = ""
    sample_requests_performed: int = 0

@dataclass
class WAFAnalysisResult:
    classification: WAFClassification
    status_code: int
    matched_indicator: str
    provider_hint: str = ""
    summary: str = ""

@dataclass
class DDoSSymptomResult:
    symptom_observed: bool
    rate_limiting_detected: bool
    service_unreachable: bool
    latency_anomaly: bool
    summary: str

@dataclass
class DRMSignalingData:
    drm_system: str             # Widevine, PlayReady, FairPlay, Unknown
    scheme_id_uri: str = ""
    default_kid: str = ""
    keyformat: str = ""

@dataclass
class HLSVariant:
    bandwidth: int
    resolution: str
    codecs: str
    uri: str

@dataclass
class HLSManifestData:
    is_master: bool
    version: int
    target_duration: float
    media_sequence: int
    playlist_type: str
    variants: List[HLSVariant] = field(default_factory=list)
    drm_signaling: List[DRMSignalingData] = field(default_factory=list)
    ad_indicators: List[str] = field(default_factory=list)

@dataclass
class DASHRepresentation:
    id_str: str
    bandwidth: int
    width: int
    height: int
    codecs: str
    mime_type: str

@dataclass
class DASHManifestData:
    mpd_type: str
    min_buffer_time: str
    base_urls: List[str] = field(default_factory=list)
    representations: List[DASHRepresentation] = field(default_factory=list)
    drm_signaling: List[DRMSignalingData] = field(default_factory=list)
    ad_indicators: List[str] = field(default_factory=list)

@dataclass
class SegmentSampleResult:
    segment_url: str
    status_code: int
    duration_ms: float
    bytes_downloaded: int
    content_type: str
    success: bool
