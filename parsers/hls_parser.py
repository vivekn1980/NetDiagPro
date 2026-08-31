import re
import urllib.parse
from typing import List, Dict, Any, Tuple
from models.phase5_models import HLSManifestData, HLSVariant, DRMSignalingData
from utils.logger import logger

class HLSParser:
    """
    Phase 5F: Production HLS (.m3u8) Playlist Parser.
    Parses Master and Media playlists without external dependencies.
    Extracts variants, resolution, codecs, target duration, DRM signaling, and ad indicators.
    """

    @staticmethod
    def parse_manifest(content: str, base_url: str = "") -> HLSManifestData:
        lines = [line.strip() for line in content.splitlines() if line.strip()]

        if not lines or not lines[0].startswith("#EXTM3U"):
            logger.warning("HLS Parser note: Content does not begin with valid #EXTM3U header tag.")

        is_master = any("#EXT-X-STREAM-INF" in line for line in lines)
        version = 1
        target_duration = 0.0
        media_sequence = 0
        playlist_type = "UNKNOWN"
        variants: List[HLSVariant] = []
        drm_signaling: List[DRMSignalingData] = []
        ad_indicators: List[str] = []

        i = 0
        while i < len(lines):
            line = lines[i]

            # Version
            if line.startswith("#EXT-X-VERSION:"):
                try:
                    version = int(line.split(":")[1])
                except ValueError:
                    pass

            # Target Duration
            elif line.startswith("#EXT-X-TARGETDURATION:"):
                try:
                    target_duration = float(line.split(":")[1])
                except ValueError:
                    pass

            # Media Sequence
            elif line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
                try:
                    media_sequence = int(line.split(":")[1])
                except ValueError:
                    pass

            # Playlist Type
            elif line.startswith("#EXT-X-PLAYLIST-TYPE:"):
                playlist_type = line.split(":")[1].strip()

            # Master Playlist Stream Variant
            elif line.startswith("#EXT-X-STREAM-INF:"):
                attr_str = line[len("#EXT-X-STREAM-INF:"):].strip()
                bandwidth = HLSParser._extract_attr_int(attr_str, "BANDWIDTH")
                resolution = HLSParser._extract_attr_str(attr_str, "RESOLUTION")
                codecs = HLSParser._extract_attr_str(attr_str, "CODECS")

                # The next non-comment line is the variant URI
                variant_uri = ""
                j = i + 1
                while j < len(lines):
                    if not lines[j].startswith("#"):
                        variant_uri = lines[j]
                        break
                    j += 1

                if base_url and variant_uri and not variant_uri.startswith("http"):
                    variant_uri = urllib.parse.urljoin(base_url, variant_uri)

                variants.append(HLSVariant(
                    bandwidth=bandwidth,
                    resolution=resolution,
                    codecs=codecs,
                    uri=variant_uri
                ))

            # DRM Signaling
            elif line.startswith("#EXT-X-KEY:"):
                attr_str = line[len("#EXT-X-KEY:"):].strip()
                keyformat = HLSParser._extract_attr_str(attr_str, "KEYFORMAT")
                method = HLSParser._extract_attr_str(attr_str, "METHOD")

                drm_system = "Unknown DRM"
                if "streamingkeydelivery" in keyformat.lower() or "fairplay" in keyformat.lower():
                    drm_system = "FairPlay"
                elif "widevine" in keyformat.lower():
                    drm_system = "Widevine"
                elif method:
                    drm_system = f"HLS-KEY ({method})"

                drm_signaling.append(DRMSignalingData(
                    drm_system=drm_system,
                    keyformat=keyformat
                ))

            # Ad / Event Signaling
            elif any(marker in line for marker in ["SCTE35", "EXT-X-DATERANGE", "EXT-OATCLS-SCTE35"]):
                ad_indicators.append(line)

            i += 1

        return HLSManifestData(
            is_master=is_master,
            version=version,
            target_duration=target_duration,
            media_sequence=media_sequence,
            playlist_type=playlist_type,
            variants=variants,
            drm_signaling=drm_signaling,
            ad_indicators=ad_indicators
        )

    @staticmethod
    def _extract_attr_int(attr_str: str, key: str) -> int:
        match = re.search(rf"{key}=(\d+)", attr_str)
        return int(match.group(1)) if match else 0

    @staticmethod
    def _extract_attr_str(attr_str: str, key: str) -> str:
        match = re.search(rf'{key}="?([^",]+)"?', attr_str)
        return match.group(1) if match else ""
