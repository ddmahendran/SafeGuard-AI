"""
API-level threat-intel integration tests (in-process Flask test client).

Uses a temporary SQLite DB and an isolated feed cache so the real project DB and
cache are untouched. No live malicious websites, no real feed download (feed is
either seeded into the temp cache or pointed at an unreachable host).

Covers:
- /api/url feed match -> Critical + detection_source + threat_intel + reason
- /api/url rule phishing not in feed -> not Low
- /api/url legit -> Low, unknown -> Unverified, malformed -> Unverified
- /api/history stores the final Critical result
- /api/url unauth -> 401
- feed unavailable (isolated empty cache + unreachable host) -> rule-based,
  never falsely safe
- dashboard aggregates Critical URLs as high/flagged
"""
import sys, os, json, time, tempfile, pathlib, unittest
sys.path.insert(0, r'C:\Users\ADMIN\OneDrive\Desktop\SafeGuard AI')

from backend.services import threat_intel
from backend.services.url_service import reset_feed_cache


class ThreatIntelAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.cache = self.tmp / 'cache'; self.cache.mkdir()
        # isolate feed cache paths
        self._orig_cache = (threat_intel.CACHE_FILE, threat_intel.META_FILE,
                            threat_intel.OPENPHISH_FEED_URL)
        threat_intel.CACHE_FILE = self.cache / 'feed.txt'
        threat_intel.META_FILE = self.cache / 'meta.json'
        reset_feed_cache()
        # isolate DB
        self._orig_db_uri = None
        import backend.config as cfg
        self._orig_db_uri = cfg.Config.SQLALCHEMY_DATABASE_URI
        cfg.Config.SQLALCHEMY_DATABASE_URI = 'sqlite:///' + str(self.tmp / 'test.db')

        from backend.app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        email = 't' + str(time.time()) + '@test.com'
        self.client.post('/api/register', json={'username':'u','email':email,'password':'pass123'})
        self.client.post('/api/login', json={'email':email,'password':'pass123'})
        self.email = email

    def tearDown(self):
        threat_intel.CACHE_FILE, threat_intel.META_FILE, threat_intel.OPENPHISH_FEED_URL = self._orig_cache
        import backend.config as cfg
        cfg.Config.SQLALCHEMY_DATABASE_URI = self._orig_db_uri

    def _seed_feed(self, lines):
        (self.cache / 'feed.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
        (self.cache / 'meta.json').write_text(json.dumps({'fetched_at': time.time()}), encoding='utf-8')

    def _url(self, u):
        return self.client.post('/api/url', json={'url': u}).get_json()

    def test_feed_match_critical_with_fields(self):
        self._seed_feed(['https://sbi-secure-login.test/'])
        d = self._url('https://sbi-secure-login.test/')
        self.assertEqual(d['classification'], 'Critical risk')
        self.assertEqual(d['score'], 100)
        self.assertIn('OpenPhish', d['detection_source'])
        self.assertTrue(d['threat_intel']['matched'])
        self.assertTrue(d['reason'])
        # no internal paths/secrets leaked
        dumped = json.dumps(d)
        self.assertNotIn('backend/', dumped)
        self.assertNotIn('SECRET', dumped)

    def test_rule_phishing_not_in_feed(self):
        self._seed_feed(['https://other.test/x'])
        d = self._url('https://secure-payment.test/upi/refund')
        self.assertIn(d['classification'], ('High risk', 'Critical risk'))
        self.assertFalse(d['threat_intel']['matched'])

    def test_legit_low_unknown_unverified_malformed(self):
        self._seed_feed(['https://evil.test/x'])
        self.assertEqual(self._url('https://www.sbi.co.in/')['classification'], 'Low risk')
        self.assertEqual(self._url('https://random-domain-xyz999.com/page')['classification'], 'Unverified')
        self.assertEqual(self._url('not a url at all')['classification'], 'Unverified')

    def test_history_stores_final_result(self):
        self._seed_feed(['https://sbi-secure-login.test/'])
        self._url('https://sbi-secure-login.test/')
        h = self.client.get('/api/history').get_json()
        if isinstance(h, dict):
            h = h.get('history', list(h.values())[0] if h else [])
        found = [x for x in h if 'sbi-secure-login.test' in (x.get('input_text') or '')]
        self.assertTrue(found)
        self.assertIn('Critical', found[0]['result'])

    def test_unauth_401(self):
        c = self.app.test_client()
        r = c.post('/api/url', json={'url':'https://sbi-secure-login.test/'})
        self.assertEqual(r.status_code, 401)

    def test_feed_unavailable_rule_based(self):
        # empty cache + unreachable host -> feed unavailable, rule-based still works
        threat_intel.OPENPHISH_FEED_URL = 'https://nonexistent.invalid/feed.txt'
        reset_feed_cache()  # ensure the engine reloads the (now unavailable) feed
        d = self._url('https://sbi-secure-login.test/')
        self.assertIn(d['classification'], ('High risk', 'Critical risk'))
        self.assertFalse(d['threat_intel']['available'])
        self.assertFalse(d['threat_intel']['matched'])
        self.assertIn('unavailable', d['detection_source'].lower())
        # unknown still not safe
        self.assertEqual(self._url('https://random-domain-xyz999.com/page')['classification'], 'Unverified')
        # legit still Low
        self.assertEqual(self._url('https://www.sbi.co.in/')['classification'], 'Low risk')

    def test_dashboard_counts_critical_as_high(self):
        self._seed_feed(['https://sbi-secure-login.test/'])
        self._url('https://sbi-secure-login.test/')          # Critical (feed)
        self._url('https://secure-payment.test/upi/refund')  # Critical/High (rules)
        self._url('https://www.sbi.co.in/')                  # Low
        self._url('https://random-domain-xyz999.com/page')    # Unverified
        d = self.client.get('/api/dashboard').get_json()
        self.assertEqual(d['url'], 4)
        self.assertGreaterEqual(d['url_high'], 2)  # both Critical counted as high
        self.assertEqual(d['url_other'], 1)        # the Unverified one


if __name__ == '__main__':
    unittest.main(verbosity=2)
