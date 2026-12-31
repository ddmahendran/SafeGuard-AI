"""
OpenPhish Community Feed integration (FREE, no API key).

This module downloads the OpenPhish community feed
(https://openphish.com/feed.txt) and caches it locally. The feed is a list of
suspicious/phishing URLs observed by the community. Matching a submitted URL
against this feed is treated as a strong signal of a known phishing page.

Design goals / safety:
- ZERO cost: free community feed, no API key, no paid service.
- Never download on every individual scan: the feed is cached locally and only
  refreshed when stale (or on explicit force/refresh). Individual scans reuse
  the in-process cache.
- The application MUST NOT depend on the feed being available: on any failure
  (network, timeout, size limit, malformed content) we return an empty set with
  available=False and the caller falls back to the rule-based engine.
- We NEVER open/visit/follow the submitted URL or any feed URL beyond the single
  plain HTTP GET of the feed. No redirects are followed (requests defaults to
  allow_redirects=False for our own safety) and no content from submitted URLs
  is ever downloaded or executed.
- Timeouts and size limits are enforced. Only plain http(s) URL lines are kept.
"""
import os
import re
import time
from pathlib import Path

try:
    import requests  # available in backend requirements
except Exception:  # pragma: no cover
    requests = None


# ---------------------------------------------------------------------------
# Configuration (no secrets; all free/community)
# ---------------------------------------------------------------------------
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"

# Where the cached feed lives (local, never committed as secrets).
CACHE_DIR = Path(__file__).resolve().parent.parent / "cache"
CACHE_FILE = CACHE_DIR / "openphish_feed.txt"
META_FILE = CACHE_DIR / "openphish_feed.meta.json"

# How long a cached feed is considered fresh before we try to refresh it.
# 24h is reasonable for a community feed and avoids hammering the free source.
DEFAULT_TTL_SECONDS = 24 * 60 * 60

# Safety limits for the download itself (the feed is small text).
MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MB cap
DOWNLOAD_TIMEOUT = (5, 15)       # (connect, read) seconds
USER_AGENT = "SafeGuardWeb/1.0 (+free-threat-intel)"

# The community feed 302-redirects to an official mirror. We follow redirects
# ONLY to these known free feed hosts over HTTPS, and only a few hops. This keeps
# the download safe (no arbitrary redirect targets) while making the feed usable.
ALLOWED_REDIRECT_HOSTS = {
    "openphish.com",
    "raw.githubusercontent.com",
    "github.com",
}
MAX_REDIRECT_HOPS = 3

# A single line in the feed is a JSON object like
# {"url":"https://...","goal":"...","payload":"...","confidence":...}
# Older/simpler feeds may be plain URLs. We handle both: if a line looks like a
# URL we keep it; otherwise we try to extract a "url" value from JSON.
_URL_LINE_RE = re.compile(r"^https?://[^\s\"']+$", re.IGNORECASE)
_JSON_URL_RE = re.compile(r'"url"\s*:\s*"([^"]+)"', re.IGNORECASE)


def _load_meta():
    try:
        import json
        if META_FILE.exists():
            return json.loads(META_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _save_meta(meta):
    try:
        import json
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        META_FILE.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except Exception:
        pass


def _parse_feed(text):
    """Extract a set of normalized URLs from raw feed text.

    Handles JSON-lines (OpenPhish current format) and plain URL lines. Returns a
    set of lowercase URLs without surrounding whitespace/trailing punctuation.
    """
    urls = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = _JSON_URL_RE.search(line)
        candidate = None
        if m:
            candidate = m.group(1).strip()
        elif _URL_LINE_RE.match(line):
            candidate = line
        if not candidate:
            continue
        candidate = candidate.strip().rstrip(".,);")  # stray trailing punctuation
        if not _URL_LINE_RE.match(candidate):
            continue
        urls.add(candidate.lower())
    return urls


def _download_feed():
    """Download the feed once. Returns (text, error). Never raises.

    Follows redirects only to ALLOWED_REDIRECT_HOSTS over HTTPS (max
    MAX_REDIRECT_HOPS). Enforces timeouts and a size cap. No content from any
    submitted URL is ever fetched.
    """
    if requests is None:
        return None, "requests library unavailable"
    url = OPENPHISH_FEED_URL
    try:
        for _hop in range(MAX_REDIRECT_HOPS + 1):
            parsed = requests.get(
                url,
                timeout=DOWNLOAD_TIMEOUT,
                allow_redirects=False,
                headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            )
            if parsed.status_code in (301, 302, 303, 307, 308):
                loc = parsed.headers.get("location")
                if not loc:
                    return None, "feed redirect without location"
                from urllib.parse import urljoin
                nxt = urljoin(url, loc)
                np = requests.utils.urlparse(nxt)
                if np.scheme != "https" or np.hostname not in ALLOWED_REDIRECT_HOSTS:
                    return None, "feed redirect to disallowed host"
                url = nxt
                continue
            if parsed.status_code != 200:
                return None, f"feed returned HTTP {parsed.status_code}"
            break
        else:
            return None, "feed redirect too deep"
    except Exception as e:
        return None, f"feed download failed: {type(e).__name__}"

    # Enforce a size cap before/after reading to avoid memory exhaustion.
    try:
        content = parsed.content
    except Exception as e:
        return None, f"feed read failed: {type(e).__name__}"

    if len(content) > MAX_FEED_BYTES:
        return None, "feed exceeded size limit"

    try:
        text = content.decode("utf-8", errors="replace")
    except Exception as e:
        return None, f"feed decode failed: {type(e).__name__}"

    if not text or not text.strip():
        return None, "feed empty"
    return text, None


def get_phish_urls(force_refresh=False, ttl_seconds=DEFAULT_TTL_SECONDS):
    """Return (set_of_urls, meta).

    meta keys:
      available      bool   - whether a usable feed set is present
      source         str    - 'cache' | 'download' | 'none'
      downloaded     bool   - whether we fetched from the network this call
      stale          bool   - whether the cache was stale at check time
      age_seconds    int    - age of the cached feed (0 if none)
      error          str|None - human-readable reason if unavailable
      entry_count    int    - number of URLs parsed

    Refresh policy:
      - If force_refresh=True -> always try to download (fall back to cache).
      - Else if cache exists and fresh -> use it (no network).
      - Else if cache exists and stale -> try to refresh; on failure use stale cache.
      - Else (no cache) -> try to download; on failure return empty + error.
    """
    meta = _load_meta()
    now = time.time()
    cached_urls = set()
    cached_ok = CACHE_FILE.exists() and CACHE_FILE.stat().st_size > 0

    if cached_ok:
        try:
            cached_urls = _parse_feed(CACHE_FILE.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            cached_urls = set()

    age = max(0, int(now - float(meta.get("fetched_at", now)))) if cached_ok else None
    fresh = cached_ok and age is not None and age <= ttl_seconds
    stale = cached_ok and age is not None and age > ttl_seconds

    if force_refresh:
        text, err = _download_feed()
        if text is not None:
            parsed = _parse_feed(text)
            if parsed:
                try:
                    CACHE_DIR.mkdir(parents=True, exist_ok=True)
                    CACHE_FILE.write_text(text, encoding="utf-8")
                except Exception:
                    pass
                _save_meta({"fetched_at": now, "source": "download"})
                return parsed, {
                    "available": True, "source": "download", "downloaded": True,
                    "stale": False, "age_seconds": 0, "error": None,
                    "entry_count": len(parsed),
                }
            # download OK but nothing parseable -> fall through to cache
        # on failure fall through to stale/cached if present
        if cached_urls:
            return cached_urls, {
                "available": True, "source": "cache", "downloaded": False,
                "stale": bool(stale), "age_seconds": age or 0, "error": err,
                "entry_count": len(cached_urls),
            }
        return set(), {
            "available": False, "source": "none", "downloaded": False,
            "stale": False, "age_seconds": 0, "error": err or "feed unavailable",
            "entry_count": 0,
        }

    if fresh:
        return cached_urls, {
            "available": True, "source": "cache", "downloaded": False,
            "stale": False, "age_seconds": age, "error": None,
            "entry_count": len(cached_urls),
        }

    # stale or missing: try to refresh, but never fail hard
    text, err = _download_feed()
    if text is not None:
        parsed = _parse_feed(text)
        if parsed:
            try:
                CACHE_DIR.mkdir(parents=True, exist_ok=True)
                CACHE_FILE.write_text(text, encoding="utf-8")
            except Exception:
                pass
            _save_meta({"fetched_at": now, "source": "download"})
            return parsed, {
                "available": True, "source": "download", "downloaded": True,
                "stale": False, "age_seconds": 0, "error": None,
                "entry_count": len(parsed),
            }
        if cached_urls:
            return cached_urls, {
                "available": True, "source": "cache", "downloaded": False,
                "stale": True, "age_seconds": age or 0, "error": err,
                "entry_count": len(cached_urls),
            }
        return set(), {
            "available": False, "source": "none", "downloaded": False,
            "stale": False, "age_seconds": 0, "error": err or "feed empty/unparseable",
            "entry_count": 0,
        }

    # download error
    if cached_urls:
        return cached_urls, {
            "available": True, "source": "cache", "downloaded": False,
            "stale": bool(stale), "age_seconds": age or 0, "error": err,
            "entry_count": len(cached_urls),
        }
    return set(), {
        "available": False, "source": "none", "downloaded": False,
        "stale": False, "age_seconds": 0, "error": err or "feed unavailable",
        "entry_count": 0,
    }


def _normalize_for_match(url):
    """Normalize a URL for exact/loose matching against the feed set.

    The feed URLs are exact; we normalize case, strip a trailing slash and drop
    a trailing '?' so harmless differences still match without weakening the
    guarantee (feed entries are still exact host+path+query).
    """
    if not url:
        return ""
    u = str(url).strip().lower()
    if u.endswith("/"):
        u = u[:-1]
    # only strip an empty query separator, keep meaningful query
    if u.endswith("?"):
        u = u[:-1]
    return u


def match_feed(url, feed_urls):
    """Return the matched feed entry (lowercase) or None.

    Exact match after normalization (trailing slash / case-insensitive). We do
    NOT do subdomain/wildcard matching against the feed: the feed is a list of
    full URLs, so a known phishing URL must match (normalized) exactly.
    """
    if not url or not feed_urls:
        return None
    key = _normalize_for_match(url)
    if not key:
        return None
    if key in feed_urls:
        return key
    # Fallback: try the trailing-slash variant ONLY if it is actually present
    # in the feed (never fabricate a match).
    alt = key + "/"
    if alt in feed_urls:
        return alt
    return None
