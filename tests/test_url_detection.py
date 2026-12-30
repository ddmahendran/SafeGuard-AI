"""
Unit tests for URL scam detection (backend/services/url_service.py).

Run with: python -m pytest tests/test_url_detection.py
       or:    python -m unittest tests.test_url_detection

These tests use synthetic .test domains and do not require network access.
"""
import os
import sys
import unittest

# Ensure the project root is importable regardless of CWD
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.services.url_service import inspect_url


def classify(score):
    if score >= 80:
        return "Critical risk"
    if score >= 60:
        return "High risk"
    if score >= 30:
        return "Medium risk"
    return "Low risk"


class TestHighRiskPhishing(unittest.TestCase):
    """High-risk phishing simulations must not be classified as Low risk."""

    PHISHING_URLS = [
        "https://sbi-secure-login.test/",
        "https://account-verification.test/sbi/",
        "https://customer-support.test/paytm/",
        "https://secure-payment.test/upi/refund",
        "https://aadhaar-services.test/update/",
        "https://rewards-center.test/member/claim",
    ]

    def test_phishing_not_low_risk(self):
        for url in self.PHISHING_URLS:
            res = inspect_url(url)
            self.assertNotEqual(
                res["classification"], "Low risk",
                msg=f"{url} classified as Low risk (score={res['score']}): {res['indicators']}"
            )

    def test_phishing_score_thresholds(self):
        # All phishing URLs must reach at least Medium (>= 30)
        for url in self.PHISHING_URLS:
            res = inspect_url(url)
            self.assertGreaterEqual(
                res["score"], 30,
                msg=f"{url} score={res['score']} below Medium threshold"
            )

    def test_strong_phishing_high_risk(self):
        # URLs with brand impersonation + sensitive patterns should be High or Critical
        strong = [
            "https://sbi-secure-login.test/",
            "https://account-verification.test/sbi/",
            "https://secure-payment.test/upi/refund",
        ]
        for url in strong:
            res = inspect_url(url)
            self.assertGreaterEqual(
                res["score"], 60,
                msg=f"{url} expected High/Critical, got score={res['score']} cls={res['classification']}"
            )

    def test_brand_impersonation_detected(self):
        res = inspect_url("https://sbi-secure-login.test/")
        self.assertIn("Brand impersonation", " ".join(res["indicators"]))
        self.assertTrue(res["suspicious_components"])
        comps = res["suspicious_components"]
        self.assertEqual(comps[0]["type"], "brand_impersonation")
        self.assertEqual(comps[0]["brand"], "sbi")

    def test_ukip_patterns(self):
        # UPI / OTP / password collection
        res = inspect_url("https://secure-payment.test/upi/refund")
        joined = " ".join(res["indicators"])
        self.assertIn("OTP", joined)
        self.assertIn("UPI", joined)

    def test_kyc_aadhaar_patterns(self):
        res = inspect_url("https://aadhaar-services.test/update/")
        joined = " ".join(res["indicators"])
        self.assertIn("KYC", joined)

    def test_rewards_patterns(self):
        res = inspect_url("https://rewards-center.test/member/claim")
        joined = " ".join(res["indicators"])
        self.assertIn("rewards", joined.lower())

    def test_response_shape(self):
        res = inspect_url("https://sbi-secure-login.test/")
        for field in ["url", "risk", "classification", "score", "indicators",
                      "suspicious_components", "host", "registered_domain",
                      "scheme", "recommended_action", "limitation"]:
            self.assertIn(field, res, msg=f"missing field: {field}")
        self.assertEqual(res["url"], "https://sbi-secure-login.test/")
        self.assertEqual(res["host"], "sbi-secure-login.test")
        self.assertEqual(res["registered_domain"], "sbi-secure-login.test")
        self.assertTrue(res["recommended_action"])
        self.assertIsInstance(res["suspicious_components"], list)


class TestLegitimateDomains(unittest.TestCase):
    """Legitimate official domains must be Low risk and not flagged for impersonation."""

    LEGIT_URLS = [
        "https://www.sbi.co.in/",
        "https://www.google.com/",
        "https://www.amazon.in/",
        "https://www.wikipedia.org/",
    ]

    def test_legitimate_low_risk(self):
        for url in self.LEGIT_URLS:
            res = inspect_url(url)
            self.assertEqual(
                res["classification"], "Low risk",
                msg=f"{url} misclassified: score={res['score']} cls={res['classification']} indicators={res['indicators']}"
            )

    def test_no_false_impersonation(self):
        for url in self.LEGIT_URLS:
            res = inspect_url(url)
            joined = " ".join(res["indicators"]).lower()
            self.assertNotIn("impersonation", joined,
                             msg=f"{url} falsely flagged: {res['indicators']}")

    def test_registered_domain_calculation(self):
        # www.sbi.co.in -> sbi.co.in (multi-part TLD .co.in)
        res = inspect_url("https://www.sbi.co.in/")
        self.assertEqual(res["registered_domain"], "sbi.co.in")


class TestScoringRules(unittest.TestCase):

    def test_https_not_safety_indicator(self):
        # HTTPS must not lower the score relative to HTTP
        http = inspect_url("http://example.com/page")
        https = inspect_url("https://example.com/page")
        self.assertGreaterEqual(
            https["score"], http["score"],
            msg="HTTPS should not reduce score"
        )

    def test_ip_address_flagged(self):
        res = inspect_url("https://192.168.1.1/login")
        self.assertIn("IP address", " ".join(res["indicators"]))
        self.assertGreaterEqual(res["score"], 30)

    def test_url_shortener_flagged(self):
        res = inspect_url("https://bit.ly/abc123")
        joined = " ".join(res["indicators"]).lower()
        self.assertIn("shortener", joined)

    def test_subdomain_structure(self):
        res = inspect_url("https://a.b.c.d.e.test/login")
        joined = " ".join(res["indicators"]).lower()
        self.assertIn("subdomain", joined)

    def test_score_clamped_to_100(self):
        # Combine many indicators to ensure score is clamped at 100
        url = ("https://sbi-secure-login.test/upi/refund/password/otp/"
               "verify/account/kyc/rewards/claim/payment")
        res = inspect_url(url)
        self.assertLessEqual(res["score"], 100)
        self.assertEqual(res["classification"], "Critical risk")

    def test_score_non_negative(self):
        for url in ["https://example.com/", "https://www.google.com/"]:
            res = inspect_url(url)
            self.assertGreaterEqual(res["score"], 0)


class TestClassificationThresholds(unittest.TestCase):
    """Boundary values must map to the correct classification."""

    def test_boundary_29_low(self):
        # Build a score that should be exactly in 0-29 band (Low)
        # Single context term gives 8; single TLD gives 10; single hyphen 8
        # These are all < 30 individually. Use a clean low-signal URL.
        res = inspect_url("https://sub.example.com/help")
        self.assertLessEqual(res["score"], 29)

    def test_boundary_30_medium(self):
        # Brand impersonation alone = 40 -> Medium
        res = inspect_url("https://paytm-fake.test/")
        self.assertGreaterEqual(res["score"], 30)
        self.assertLessEqual(res["score"], 59)
        self.assertEqual(res["classification"], "Medium risk")

    def test_boundary_60_high(self):
        # brand(40) + login(25) + compound(20) = 85 -> Critical, use just over 60
        # customer-support.test/paytm = 40 + 8 (context) = 48 (Medium)
        # Use IP + something to cross 60
        res = inspect_url("https://93.184.216.34/verify/payment")
        self.assertGreaterEqual(res["score"], 60)

    def test_boundary_80_critical(self):
        res = inspect_url("https://sbi-secure-login.test/upi/refund")
        self.assertGreaterEqual(res["score"], 80)
        self.assertEqual(res["classification"], "Critical risk")

    def test_thresholds_monotonic(self):
        scores = [0, 29, 30, 59, 60, 79, 80, 100]
        expected = ["Low risk", "Low risk", "Medium risk", "Medium risk",
                    "High risk", "High risk", "Critical risk", "Critical risk"]
        for s, e in zip(scores, expected):
            self.assertEqual(classify(s), e, msg=f"score {s} should be {e}")


class TestEdgeCases(unittest.TestCase):

    def test_empty_string(self):
        res = inspect_url("")
        self.assertEqual(res["classification"], "Unverified")
        self.assertEqual(res["score"], 0)

    def test_none_input(self):
        res = inspect_url(None)
        self.assertEqual(res["classification"], "Unverified")

    def test_whitespace_only(self):
        res = inspect_url("   ")
        self.assertEqual(res["classification"], "Unverified")

    def test_url_with_spaces(self):
        res = inspect_url("https://example.com/path with space")
        self.assertEqual(res["classification"], "Unverified")

    def test_scheme_only(self):
        # Should not crash; either Unverified or classified
        res = inspect_url("http://")
        self.assertIn(res["classification"],
                      ["Unverified", "Low risk", "Medium risk",
                       "High risk", "Critical risk"])

    def test_no_scheme_added(self):
        # Missing scheme should be treated as https
        res = inspect_url("example.com")
        self.assertEqual(res["scheme"], "https")
        self.assertEqual(res["host"], "example.com")

    def test_test_domain_unknown_not_auto_safe(self):
        # .test domains are synthetic/reserved. A clean .test URL with no brand
        # and no sensitive pattern is an UNKNOWN domain, so it must NOT be
        # auto-classified safe - it should be Unverified (insufficient evidence).
        res = inspect_url("https://example.test/page")
        self.assertEqual(res["classification"], "Unverified")

    def test_unicode_punycode(self):
        # Punycode / non-ASCII domain should be flagged
        res = inspect_url("https://xn--sbi-9h2b.test/login")
        joined = " ".join(res["indicators"]).lower()
        # Either punycode or login should trigger
        self.assertTrue(
            "punycode" in joined or "login" in joined,
            msg=f"Expected punycode/login indicator, got {res['indicators']}"
        )
    def test_malformed_host_with_spaces_is_rejected(self):
        # Regression: "not a url at all" must not produce a bogus registrable
        # domain ("not a url at all") with empty indicators.
        res = inspect_url("not a url at all")
        self.assertEqual(res["classification"], "Unverified")
        self.assertEqual(res["registered_domain"], "")
        self.assertTrue(
            any("invalid host" in i.lower() or "malformed" in i.lower()
                for i in res["indicators"]),
            msg=f"Expected malformed-host reason, got {res['indicators']}")

    def test_ip_registered_domain_not_mangled(self):
        # Regression: an IPv4 host must report the IP itself, not a mangled
        # domain like "1.10" produced by naive label-splitting.
        res = inspect_url("http://192.168.1.10/verify")
        self.assertEqual(res["registered_domain"], "192.168.1.10")
        self.assertNotEqual(res["registered_domain"], "1.10")
        self.assertGreaterEqual(res["score"], 30)

    def test_ip_pathological_registrable_is_ip(self):
        res = inspect_url("http://203.0.113.5/pay")
        self.assertEqual(res["registered_domain"], "203.0.113.5")


class TestLocalDevelopmentAddresses(unittest.TestCase):
    """Loopback (localhost / 127.0.0.0/8 / ::1) must get its own classification
    and must NOT be flagged as phishing just because it has no domain or uses an
    IP. Private/public IP detection must be preserved."""

    def test_localhost_is_local_development(self):
        for url in ["http://localhost:5000/", "http://localhost/", "https://localhost"]:
            res = inspect_url(url)
            self.assertEqual(res["classification"], "Local Development Address", url)
            self.assertEqual(res["score"], 0, url)
            self.assertNotEqual(res["classification"], "Low risk")
            self.assertNotEqual(res["classification"], "Critical risk")

    def test_127_0_0_1_is_local_development(self):
        for url in ["http://127.0.0.1:5000/", "http://127.0.0.1/",
                    "http://127.0.0.1:8080/verify"]:
            res = inspect_url(url)
            self.assertEqual(res["classification"], "Local Development Address", url)
            self.assertNotEqual(res["classification"], "Low risk")
            self.assertNotEqual(res["classification"], "Critical risk")
            # loopback must not carry the public-IP phishing penalty
            if url.endswith("/") or url == "http://127.0.0.1/":
                self.assertEqual(res["score"], 0, url)

    def test_ipv6_loopback_is_local_development(self):
        for url in ["http://[::1]:5000/", "http://[::1]/"]:
            res = inspect_url(url)
            self.assertEqual(res["classification"], "Local Development Address", url)
            self.assertEqual(res["score"], 0, url)
            self.assertEqual(res["host"], "::1", url)

    def test_loopback_not_marked_as_ip_phishing(self):
        # The indicator should describe a loopback/local address, not the
        # phishing "IP address used as host" penalty.
        res = inspect_url("http://127.0.0.1:5000/")
        joined = " ".join(res["indicators"]).lower()
        self.assertNotIn("ip address used as host", joined)
        self.assertTrue("loopback" in joined or "local" in joined,
                        msg=f"Expected loopback indicator, got {res['indicators']}")

    def test_loopback_with_path_still_local_not_phishing(self):
        # Even with a sensitive path, loopback must not be escalated to phishing.
        res = inspect_url("http://127.0.0.1/login/verify/otp")
        self.assertEqual(res["classification"], "Local Development Address")
        self.assertNotEqual(res["classification"], "Critical risk")
        self.assertNotEqual(res["classification"], "High risk")

    def test_private_ip_not_auto_safe_but_not_local_development(self):
        # Private/reserved IPs are not loopback: must NOT be "Local Development
        # Address" and must NOT be auto-classified safe/Low.
        for url in ["http://192.168.1.10/verify", "http://10.0.0.5/payment",
                    "http://172.16.5.4/"]:
            res = inspect_url(url)
            self.assertNotEqual(res["classification"], "Local Development Address", url)
            self.assertNotEqual(res["classification"], "Low risk", url)
            self.assertNotEqual(res["classification"], "Unverified", url)
            # still flagged as suspicious (IP penalty retained)
            self.assertGreaterEqual(res["score"], 30, url)

    def test_public_ip_detection_preserved(self):
        # Public IPs keep the existing IP risk behavior (not Local Dev).
        res = inspect_url("http://8.8.8.8/")
        self.assertNotEqual(res["classification"], "Local Development Address")
        self.assertNotEqual(res["classification"], "Low risk")
        self.assertGreaterEqual(res["score"], 30)

    def test_local_development_has_explanatory_action(self):
        res = inspect_url("http://localhost:5000/")
        self.assertIn("local", res["recommended_action"].lower())
        self.assertIn("not a public", res["recommended_action"].lower()
                      or "publicly accessible" in res["recommended_action"].lower())
        self.assertTrue(res["reason"] or res["indicators"])


class TestQRIntegration(unittest.TestCase):
    """inspect_url must work for QR-decoded URLs (same shape)."""

    def test_qr_url_shape(self):
        res = inspect_url("https://sbi-secure-login.test/")
        self.assertIsInstance(res, dict)
        self.assertIn("classification", res)
        self.assertIn("score", res)
        self.assertIn("indicators", res)
        self.assertIn("recommended_action", res)


if __name__ == "__main__":
    unittest.main(verbosity=2)
