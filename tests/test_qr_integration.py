"""
Step 5: QR integration tests.

Verifies that QR decoding routes decoded URL payloads through the same
rule-based `inspect_url` engine used for direct URL scans, and that error
handling (invalid image / no QR code) degrades gracefully.

No live websites are visited; QR images are generated locally from synthetic
.test / plain-text payloads.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.services.qr_service import decode_qr

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "qr")


class TestQRIntegration(unittest.TestCase):
    def test_qr_phishing_url_routes_to_inspect_url(self):
        res = decode_qr(os.path.join(FIX, "qr_phishing.png"))
        self.assertNotIn("error", res, msg=res.get("error"))
        self.assertEqual(res["decoded"], "https://sbi-secure-login.test/")
        self.assertIn("url_inspection", res)
        ui = res["url_inspection"]
        self.assertIn(ui["classification"], ("High risk", "Critical risk"))
        self.assertGreaterEqual(ui["score"], 60)
        self.assertTrue(ui["recommended_action"])

    def test_qr_plain_text_no_url_inspection(self):
        res = decode_qr(os.path.join(FIX, "qr_plain.png"))
        self.assertNotIn("error", res, msg=res.get("error"))
        self.assertEqual(res["decoded"], "Hello SafeGuard QR")
        self.assertNotIn("url_inspection", res)

    def test_qr_invalid_image_error(self):
        res = decode_qr(os.path.join(FIX, "invalid.png"))
        self.assertIn("error", res)
        self.assertEqual(res["error"], "Invalid image")

    def test_qr_no_qr_code_found(self):
        res = decode_qr(os.path.join(FIX, "not_qr.png"))
        self.assertIn("error", res)
        self.assertEqual(res["error"], "No QR code found")


if __name__ == "__main__":
    unittest.main(verbosity=2)