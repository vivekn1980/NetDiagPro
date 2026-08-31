import unittest
from parsers.hls_parser import HLSParser

class TestHLSParser(unittest.TestCase):
    def test_parse_master_playlist(self):
        sample_master = """#EXTM3U
#EXT-X-VERSION:4
#EXT-X-STREAM-INF:BANDWIDTH=1280000,RESOLUTION=720x480,CODECS="avc1.4d401e,mp4a.40.2"
http://example.com/low.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=2560000,RESOLUTION=1280x720,CODECS="avc1.4d401f,mp4a.40.2"
http://example.com/high.m3u8
"""
        data = HLSParser.parse_manifest(sample_master)
        self.assertTrue(data.is_master)
        self.assertEqual(data.version, 4)
        self.assertEqual(len(data.variants), 2)
        self.assertEqual(data.variants[0].bandwidth, 1280000)
        self.assertEqual(data.variants[0].resolution, "720x480")
        self.assertEqual(data.variants[1].bandwidth, 2560000)

    def test_parse_media_playlist_with_drm_and_ad(self):
        sample_media = """#EXTM3U
#EXT-X-VERSION:3
#EXT-X-TARGETDURATION:10
#EXT-X-MEDIA-SEQUENCE:0
#EXT-X-KEY:METHOD=SAMPLE-AES,KEYFORMAT="com.apple.streamingkeydelivery",URI="skd://key1"
#EXT-X-DATERANGE:ID="ad1",SCTE35-OUT=0xFC30
#EXTINF:9.009,
segment1.ts
"""
        data = HLSParser.parse_manifest(sample_media)
        self.assertFalse(data.is_master)
        self.assertEqual(data.target_duration, 10.0)
        self.assertEqual(len(data.drm_signaling), 1)
        self.assertEqual(data.drm_signaling[0].drm_system, "FairPlay")
        self.assertEqual(len(data.ad_indicators), 1)

if __name__ == "__main__":
    unittest.main()
