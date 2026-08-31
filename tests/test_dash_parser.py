import unittest
from parsers.dash_parser import DASHParser

class TestDASHParser(unittest.TestCase):
    def test_parse_valid_mpd_with_widevine_drm(self):
        sample_mpd = """<?xml version="1.0" encoding="utf-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="static" minBufferTime="PT1.5S">
    <Period>
        <BaseURL>https://cdn.example.com/dash/</BaseURL>
        <AdaptationSet mimeType="video/mp4">
            <ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" default_KID="12345"/>
            <Representation id="v1080" bandwidth="4500000" width="1920" height="1080" codecs="avc1.640028"/>
            <Representation id="v720" bandwidth="2200000" width="1280" height="720" codecs="avc1.4d401f"/>
        </AdaptationSet>
    </Period>
</MPD>"""
        data = DASHParser.parse_manifest(sample_mpd)
        self.assertEqual(data.mpd_type, "static")
        self.assertEqual(len(data.base_urls), 1)
        self.assertEqual(data.base_urls[0], "https://cdn.example.com/dash/")
        self.assertEqual(len(data.representations), 2)
        self.assertEqual(data.representations[0].width, 1920)
        self.assertEqual(len(data.drm_signaling), 1)
        self.assertEqual(data.drm_signaling[0].drm_system, "Widevine")

    def test_malformed_xml(self):
        data = DASHParser.parse_manifest("<MPD>unclosed tag")
        self.assertEqual(data.mpd_type, "MALFORMED_XML")
        self.assertEqual(len(data.ad_indicators), 1)

if __name__ == "__main__":
    unittest.main()
