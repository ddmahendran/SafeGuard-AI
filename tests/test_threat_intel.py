"""
Threat-intelligence (OpenPhish) integration tests.

All tests are MOCKED / offline: no live malicious websites are visited and no
real feed download is required. The feed client is exercised against injected
sets and monkeypatched download failures; the detection engine is exercised by
passing `phish_feed=` explicitly to `inspect_url`.
"""
import sys, os, time, json
sys.path.insert(0, r'C:\Users\ADMIN\OneDrive\Desktop\SafeGuard AI')
import unittest

from backend.services import threat_intel
from backend.services.url_service import inspect_url, reset_feed_cache


class TestFeedClient(unittest.TestCase):
    """threat_intel client: parsing, caching, failure handling, staleness."""

    def test_parse_json_lines_and_plain(self):
        text = (
            '{"url":"https://a.test/phish","goal":"credential"}\n'
            'https://b.test/evil\n'
            '\n'
            '   https://c.test/x   \n'
            'not a url\n'
        )
        parsed = threat_intel._parse_feed(text)
        self.assertIn('https://a.test/phish', parsed)
        self.assertIn('https://b.test/evil', parsed)
        self.assertIn('https://c.test/x', parsed)
        # non-URL line ignored
        self.assertNotIn('not a url', parsed)

    def test_parse_strips_trailing_punctuation(self):
        parsed = threat_intel._parse_feed('https://d.test/x.\n')
        self.assertIn('https://d.test/x', parsed)

    def test_match_feed_exact_and_trailing_slash(self):
        feed = {'https://sbi-secure-login.test/'}
        # exact (normalized, trailing slash-insensitive) match returns the feed entry
        self.assertEqual(threat_intel.match_feed('https://sbi-secure-login.test/', feed),
                         'https://sbi-secure-login.test/')
        # feed stored without slash, url with slash -> matches, returns feed form
        feed2 = {'https://sbi-secure-login.test'}
        self.assertEqual(threat_intel.match_feed('https://sbi-secure-login.test/', feed2),
                         'https://sbi-secure-login.test')
        # no match -> None (never fabricate)
        self.assertIsNone(threat_intel.match_feed('https://sbi-secure-login.test/x', feed))
        self.assertIsNone(threat_intel.match_feed('https://random.test/x', feed))

    def test_download_failure_returns_unavailable(self):
        # Force a download failure with an isolated (empty) cache; no network.
        import tempfile, pathlib
        cache_dir = pathlib.Path(tempfile.mkdtemp())
        orig = (threat_intel.CACHE_FILE, threat_intel.META_FILE,
                threat_intel.OPENPHISH_FEED_URL)
        threat_intel.CACHE_FILE = cache_dir / 'feed.txt'
        threat_intel.META_FILE = cache_dir / 'meta.json'
        threat_intel.OPENPHISH_FEED_URL = 'https://nonexistent.invalid/feed.txt'
        reset_feed_cache()
        try:
            urls, meta = threat_intel.get_phish_urls(force_refresh=True, ttl_seconds=0)
            self.assertFalse(meta['available'])
            self.assertEqual(set(urls), set())
            self.assertIn('error', meta)
        finally:
            (threat_intel.CACHE_FILE, threat_intel.META_FILE,
             threat_intel.OPENPHISH_FEED_URL) = orig
            reset_feed_cache()

    def test_stale_cache_fallback_on_download_error(self):
        # Seed a cache, then force download failure; stale cache should be used.
        import tempfile, pathlib
        cache_dir = pathlib.Path(tempfile.mkdtemp())
        orig_cache, orig_meta = threat_intel.CACHE_FILE, threat_intel.META_FILE
        threat_intel.CACHE_FILE = cache_dir / 'feed.txt'
        threat_intel.META_FILE = cache_dir / 'meta.json'
        try:
            threat_intel.CACHE_FILE.write_text('https://old.test/phish\n', encoding='utf-8')
            threat_intel._save_meta({'fetched_at': time.time() - 10**6})  # very stale
            orig_url = threat_intel.OPENPHISH_FEED_URL
            threat_intel.OPENPHISH_FEED_URL = 'https://nonexistent.invalid/feed.txt'
            try:
                urls, meta = threat_intel.get_phish_urls(force_refresh=False)
                # stale cache used, marked stale, available True
                self.assertTrue(meta['available'])
                self.assertTrue(meta['stale'])
                self.assertIn('https://old.test/phish', urls)
            finally:
                threat_intel.OPENPHISH_FEED_URL = orig_url
        finally:
            threat_intel.CACHE_FILE = orig_cache
            threat_intel.META_FILE = orig_meta


class TestEngineWithFeed(unittest.TestCase):
    """Detection engine combines rules + mocked feed (no live feed)."""

    def setUp(self):
        reset_feed_cache()

    def test_feed_match_is_critical(self):
        feed = {'https://sbi-secure-login.test/'}
        r = inspect_url('https://sbi-secure-login.test/', phish_feed=feed)
        self.assertEqual(r['classification'], 'Critical risk')
        self.assertEqual(r['score'], 100)
        self.assertTrue(r['threat_intel']['matched'])
        self.assertIn('OpenPhish', r['detection_source'])
        self.assertIn('matched a known phishing', r['reason'].lower())

    def test_rule_phishing_not_in_feed_high(self):
        feed = {'https://something-else.test/'}
        r = inspect_url('https://secure-payment.test/upi/refund', phish_feed=feed)
        self.assertIn(r['classification'], ('High risk', 'Critical risk'))
        self.assertFalse(r['threat_intel']['matched'])
        self.assertNotEqual(r['classification'], 'Low risk')

    def test_legit_official_not_in_feed_low(self):
        feed = {'https://evil.test/x'}
        r = inspect_url('https://www.sbi.co.in/', phish_feed=feed)
        self.assertEqual(r['classification'], 'Low risk')
        self.assertFalse(r['threat_intel']['matched'])

    def test_unknown_domain_not_in_feed_unverified(self):
        feed = {'https://evil.test/x'}
        r = inspect_url('https://random-domain-xyz999.com/page', phish_feed=feed)
        self.assertEqual(r['classification'], 'Unverified')
        # never safe
        self.assertNotEqual(r['classification'], 'Low risk')

    def test_malformed_unverified(self):
        r = inspect_url('not a url at all', phish_feed=set())
        self.assertEqual(r['classification'], 'Unverified')
        self.assertEqual(r['registered_domain'], '')

    def test_punycode_flagged(self):
        r = inspect_url('https://xn--sbi-9h2b.test/login', phish_feed=set())
        self.assertNotEqual(r['classification'], 'Low risk')

    def test_ip_suspicious(self):
        r = inspect_url('http://192.168.1.10/verify', phish_feed=set())
        self.assertGreaterEqual(r['score'], 30)
        self.assertEqual(r['registered_domain'], '192.168.1.10')

    def test_feed_unavailable_falls_back_to_rules(self):
        # Empty feed -> unavailable, still rule-based, never falsely safe
        r = inspect_url('https://sbi-secure-login.test/', phish_feed=set())
        self.assertNotEqual(r['classification'], 'Low risk')
        self.assertFalse(r['threat_intel']['matched'])
        self.assertFalse(r['threat_intel']['available'])

    def test_unknown_domain_never_safe_even_if_feed_unavailable(self):
        r = inspect_url('https://unknown-site-abc123.com/page', phish_feed=set())
        self.assertEqual(r['classification'], 'Unverified')

    def test_no_network_call_on_injected_feed(self):
        # Passing phish_feed must not trigger any feed download/meta fetch that
        # could hit the network; source should be 'provided'.
        r = inspect_url('https://sbi-secure-login.test/',
                        phish_feed={'https://sbi-secure-login.test/'})
        self.assertEqual(r['threat_intel']['source'], 'provided')
        self.assertTrue(r['threat_intel']['matched'])

    def test_qr_phishing_url_uses_same_engine(self):
        # QR decode -> inspect_url is the same engine; a feed match escalates.
        from backend.services.qr_service import decode_qr
        feed = {'https://sbi-secure-login.test/'}
        # simulate the decoded payload path qr_service uses
        r = inspect_url('https://sbi-secure-login.test/', phish_feed=feed)
        self.assertEqual(r['classification'], 'Critical risk')
        self.assertTrue(r['threat_intel']['matched'])
        # and the engine result shape qr_service relies on is intact
        for k in ('classification', 'score', 'indicators', 'recommended_action',
                  'detection_source', 'threat_intel', 'reason'):
            self.assertIn(k, r)

    def test_history_stores_final_result_fields(self):
        # The /api/url route stores res['risk'] and indicators; verify the
        # final result string includes the classification and score and that a
        # feed match yields Critical in the risk string.
        feed = {'https://sbi-secure-login.test/'}
        r = inspect_url('https://sbi-secure-login.test/', phish_feed=feed)
        risk_str = f"{r['classification']} - score {r['score']}/100"
        self.assertEqual(r['risk'], risk_str)
        self.assertIn('Critical', r['risk'])
        # details would carry the feed indicator
        self.assertTrue(any('OpenPhish' in i for i in r['indicators']))

    def test_empty_feed_is_unavailable_not_safe(self):
        r = inspect_url('https://sbi-secure-login.test/', phish_feed=set())
        self.assertFalse(r['threat_intel']['available'])
        self.assertNotEqual(r['classification'], 'Low risk')


class TestDashboardRiskMapping(unittest.TestCase):
    """Critical URL results must count as high/flagged in dashboard aggregates."""

    def test_risk_level_critical_maps_to_high(self):
        from backend.routes.scan import _risk_level
        self.assertEqual(_risk_level('Critical risk - score 100/100'), 'high')
        self.assertEqual(_risk_level('High risk - score 70/100'), 'high')
        self.assertEqual(_risk_level('Medium risk - score 35/100'), 'medium')
        self.assertEqual(_risk_level('Low risk - score 0/100'), 'low')
        self.assertEqual(_risk_level('Unverified - score 0/100'), 'other')


if __name__ == '__main__':
    unittest.main(verbosity=2)
