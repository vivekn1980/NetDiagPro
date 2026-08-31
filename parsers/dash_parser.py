import xml.etree.ElementTree as ET
from typing import List, Dict, Any
from models.phase5_models import DASHManifestData, DASHRepresentation, DRMSignalingData
from utils.logger import logger

class DASHParser:
    """
    Phase 5G: Production MPEG-DASH (.mpd) XML Manifest Parser.
    Uses stdlib xml.etree.ElementTree without third-party XML packages.
    Parses MPD structure, AdaptationSet, Representation attributes, BaseURL,
    DRM ContentProtection signaling, and EventStream markers.
    """

    # DRM SchemeIdURI Registry
    DRM_SCHEMES = {
        "urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed": "Widevine",
        "urn:uuid:9a04f07d-9840-4286-ab92-e65be0885f95": "PlayReady",
        "urn:uuid:94ce868f-73af-4f6c-8a35-3b0177d41074": "FairPlay",
    }

    @staticmethod
    def parse_manifest(content: str) -> DASHManifestData:
        try:
            root = ET.fromstring(content)
        except ET.ParseError as pe:
            logger.error(f"DASH Parser XML ParseError: {pe}")
            return DASHManifestData(
                mpd_type="MALFORMED_XML",
                min_buffer_time="0s",
                base_urls=[], representations=[], drm_signaling=[], ad_indicators=["XML Parse Error"]
            )

        # Handle XML Namespaces dynamically
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"

        mpd_type = root.attrib.get("type", "static")
        min_buffer_time = root.attrib.get("minBufferTime", "")

        base_urls: List[str] = []
        for bu in root.findall(f".//{ns}BaseURL"):
            if bu.text:
                base_urls.append(bu.text.strip())

        representations: List[DASHRepresentation] = []
        for rep in root.findall(f".//{ns}Representation"):
            r_id = rep.attrib.get("id", "")
            try:
                bw = int(rep.attrib.get("bandwidth", 0))
            except ValueError:
                bw = 0
            try:
                w = int(rep.attrib.get("width", 0))
                h = int(rep.attrib.get("height", 0))
            except ValueError:
                w, h = 0, 0
            codecs = rep.attrib.get("codecs", "")
            mime_type = rep.attrib.get("mimeType", "")

            representations.append(DASHRepresentation(
                id_str=r_id,
                bandwidth=bw,
                width=w,
                height=h,
                codecs=codecs,
                mime_type=mime_type
            ))

        drm_signaling: List[DRMSignalingData] = []
        for cp in root.findall(f".//{ns}ContentProtection"):
            scheme_uri = cp.attrib.get("schemeIdUri", "").lower()
            def_kid = cp.attrib.get("cenc:default_KID", cp.attrib.get("default_KID", ""))

            drm_sys = "Unknown DRM"
            for known_uri, name in DASHParser.DRM_SCHEMES.items():
                if known_uri.lower() in scheme_uri:
                    drm_sys = name
                    break

            drm_signaling.append(DRMSignalingData(
                drm_system=drm_sys,
                scheme_id_uri=scheme_uri,
                default_kid=def_kid
            ))

        ad_indicators: List[str] = []
        for ev in root.findall(f".//{ns}EventStream"):
            scheme = ev.attrib.get("schemeIdUri", "")
            ad_indicators.append(f"DASH EventStream (scheme: {scheme})")

        return DASHManifestData(
            mpd_type=mpd_type,
            min_buffer_time=min_buffer_time,
            base_urls=base_urls,
            representations=representations,
            drm_signaling=drm_signaling,
            ad_indicators=ad_indicators
        )
