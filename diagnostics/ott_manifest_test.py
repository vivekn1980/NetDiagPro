import time
import datetime
import urllib.request
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import HLSManifestData, DASHManifestData, DRMSignalingData
from parsers.hls_parser import HLSParser
from parsers.dash_parser import DASHParser
from utils.ssrf_guard import SSRFGuard
from utils.logger import logger

class OTTManifestTest:
    """
    Phase 5H/5I: Production OTT Manifest & DRM Signaling Diagnostic Module.
    Fetches and inspects HLS (.m3u8) and MPEG-DASH (.mpd) manifests safely.
    Identifies Widevine, PlayReady, FairPlay DRM signaling and SCTE-35 ad markers
    without acquiring licenses, extracting keys, or decrypting content.
    """

    def __init__(self):
        self.name = "OTT Manifest & DRM Diagnostics"

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        target_url = f"{target_info.scheme}://{target_info.hostname}"
        if target_info.port and target_info.port not in [80, 443]:
            target_url += f":{target_info.port}"
        target_url += target_info.path or "/"

        logger.info(f"Initiating OTT Manifest Diagnostics for '{target_url}'")

        # Validate SSRF
        valid, msg = SSRFGuard.validate_url(target_url, allow_local_explicit=True)
        if not valid:
            logger.warning(f"OTT Manifest Test SSRF blocked target '{target_url}': {msg}")
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=time.time() - start_t,
                command="Manifest HTTP Fetch",
                exit_code=1,
                summary=f"SSRF Restricted: {msg}",
                metrics={"error": msg}
            )

        manifest_text, status_code = self._fetch_manifest(target_url)
        duration = time.time() - start_t

        if not manifest_text or status_code != 200:
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                command="Manifest HTTP Fetch",
                exit_code=1,
                summary=f"Unable to fetch OTT manifest from '{target_url}' (HTTP {status_code}).",
                metrics={"status_code": status_code}
            )

        # Detect Format
        is_hls = ".m3u8" in target_url.lower() or "#extm3u" in manifest_text.lower()
        is_dash = ".mpd" in target_url.lower() or "<mpd" in manifest_text.lower()

        hls_data: Optional[HLSManifestData] = None
        dash_data: Optional[DASHManifestData] = None
        drm_systems: List[str] = []
        ad_signaling: List[str] = []

        if is_hls:
            hls_data = HLSParser.parse_manifest(manifest_text, base_url=target_url)
            drm_systems = [d.drm_system for d in hls_data.drm_signaling]
            ad_signaling = hls_data.ad_indicators
            format_name = "HLS (.m3u8)"
        elif is_dash:
            dash_data = DASHParser.parse_manifest(manifest_text)
            drm_systems = [d.drm_system for d in dash_data.drm_signaling]
            ad_signaling = dash_data.ad_indicators
            format_name = "MPEG-DASH (.mpd)"
        else:
            format_name = "Generic/Unknown OTT Stream"

        drm_str = f" [DRM: {', '.join(drm_systems)}]" if drm_systems else " [No DRM Signaling]"
        ad_str = f" [Ad Signaling Detected ({len(ad_signaling)})]" if ad_signaling else ""
        summary = f"OTT Manifest Validated: {format_name}{drm_str}{ad_str}."

        metrics: Dict[str, Any] = {
            "format": format_name,
            "status_code": status_code,
            "has_drm": bool(drm_systems),
            "drm_systems": drm_systems,
            "has_ad_signaling": bool(ad_signaling),
            "ad_signaling": ad_signaling,
            "variants_count": len(hls_data.variants) if hls_data else (len(dash_data.representations) if dash_data else 0)
        }

        return TestResult(
            test_name=self.name,
            status=TestStatus.PASS,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command="Manifest HTTP Fetch & Inspection",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    def _fetch_manifest(self, url: str) -> tuple[str, int]:
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)"}
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                code = resp.getcode()
                content = resp.read(2 * 1024 * 1024)  # Max 2 MB manifest size limit
                return content.decode("utf-8", errors="ignore"), code
        except urllib.error.HTTPError as he:
            return "", he.code
        except Exception as e:
            logger.info(f"OTT Manifest fetch note for '{url}': {e}")
            return "", 0
