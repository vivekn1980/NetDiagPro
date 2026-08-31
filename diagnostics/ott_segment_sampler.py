import time
import datetime
import urllib.request
from typing import Dict, Any, List
from models.result_models import TestResult, TestStatus, TargetInfo
from models.phase5_models import SegmentSampleResult
from utils.ssrf_guard import SSRFGuard
from utils.logger import logger

class OTTSegmentSamplerTest:
    """
    Phase 5J: Safe OTT Media Segment Sampling Diagnostic Module.
    DISABLED BY DEFAULT.
    When explicitly enabled, samples up to 3 media segments using HTTP Range requests
    with strict 3s per-segment timeouts and a 1 MB max response size cap.
    """

    def __init__(self, enable_sampling: bool = False, max_segments: int = 3):
        self.name = "OTT Safe Segment Sampler"
        self.enable_sampling = enable_sampling
        self.max_segments = min(max_segments, 3)  # Hard cap at 3 segments max

    def execute(self, target_info: TargetInfo, segment_urls: List[str] = None) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        if not self.enable_sampling:
            logger.info("OTT Segment Sampler is disabled by default.")
            return TestResult(
                test_name=self.name,
                status=TestStatus.PASS,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=time.time() - start_t,
                command="Segment Sampling (Disabled)",
                exit_code=0,
                summary="Segment sampling disabled by default for safety.",
                metrics={"enabled": False, "samples_performed": 0}
            )

        urls_to_sample = (segment_urls or [])[:self.max_segments]
        sample_results: List[SegmentSampleResult] = []
        total_bytes = 0

        for url in urls_to_sample:
            if total_bytes >= 1024 * 1024:  # 1 MB total response cap
                break

            valid, msg = SSRFGuard.validate_url(url, allow_local_explicit=True)
            if not valid:
                logger.warning(f"Segment Sampler SSRF blocked segment '{url}': {msg}")
                continue

            seg_res = self._sample_single_segment(url)
            total_bytes += seg_res.bytes_downloaded
            sample_results.append(seg_res)

        duration = time.time() - start_t
        success_count = sum(1 for r in sample_results if r.success)

        summary = f"Sampled {len(sample_results)} media segments ({success_count}/{len(sample_results)} successful, {total_bytes} bytes)."

        metrics: Dict[str, Any] = {
            "enabled": True,
            "samples_performed": len(sample_results),
            "successful_samples": success_count,
            "total_bytes_downloaded": total_bytes,
            "segment_details": [
                {
                    "url": s.segment_url,
                    "status_code": s.status_code,
                    "duration_ms": s.duration_ms,
                    "bytes": s.bytes_downloaded,
                    "content_type": s.content_type,
                    "success": s.success
                }
                for s in sample_results
            ]
        }

        return TestResult(
            test_name=self.name,
            status=TestStatus.PASS if success_count == len(sample_results) else TestStatus.WARNING,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"HTTP Range GET (Max {self.max_segments} Segments)",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    def _sample_single_segment(self, url: str) -> SegmentSampleResult:
        seg_start = time.time()
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "NetDiagPro/1.0 (Windows 64-bit; Portable Network Diagnostics)",
                    "Range": "bytes=0-65535"  # Sample first 64 KB only
                }
            )
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                code = resp.getcode()
                c_type = resp.headers.get("content-type", "")
                data = resp.read(65536)  # Read up to 64 KB
                dur_ms = (time.time() - seg_start) * 1000.0
                return SegmentSampleResult(
                    segment_url=url,
                    status_code=code,
                    duration_ms=round(dur_ms, 2),
                    bytes_downloaded=len(data),
                    content_type=c_type,
                    success=(code in [200, 206])
                )
        except urllib.error.HTTPError as he:
            dur_ms = (time.time() - seg_start) * 1000.0
            return SegmentSampleResult(
                segment_url=url,
                status_code=he.code,
                duration_ms=round(dur_ms, 2),
                bytes_downloaded=0,
                content_type="",
                success=False
            )
        except Exception:
            dur_ms = (time.time() - seg_start) * 1000.0
            return SegmentSampleResult(
                segment_url=url,
                status_code=0,
                duration_ms=round(dur_ms, 2),
                bytes_downloaded=0,
                content_type="",
                success=False
            )
