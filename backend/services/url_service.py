"""
SafeGuard web - static URL inspection service (phishing / malicious URL heuristics).

Design goals (public-safety focused):
- HTTPS is NOT treated as evidence of legitimacy (phishing uses HTTPS too).
- Unknown domains are NEVER auto-classified as safe. Without a reputation data
  source we report "Unverified" when we cannot establish legitimacy.
- Legitimate official domains are not flagged just because the path contains
  words like login/secure/verification (those are normal on official sites).
- No network requests are made: we never open/visit a URL. Redirect chains are
  only inspected as text, never followed.

This is a heuristic/static analyzer. It does not verify live domain reputation,
ownership, or certificate legitimacy. See the returned `limitation` field.
"""
import re
from urllib.parse import urlparse, unquote

try:
    import idna  # provided in backend requirements
except Exception:  # pragma: no cover
    idna = None


# ---------------------------------------------------------------------------
# Public Suffix List (PSL)-aware helpers
# ---------------------------------------------------------------------------
# Bundled subset of the Public Suffix List (multi-part suffixes + a few private
# suffixes). The full live PSL is not bundled offline; this covers the common
# multi-part/ccTLD second-level suffixes used by legitimate domains. Unknown
# suffixes fall back to the standard "last two labels" rule.
MULTI_PART_SUFFIXES = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "res.in", "firm.in", "ind.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.br", "net.br", "org.br", "gov.br",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "net.nz", "org.nz",
    "co.za", "org.za", "gov.za",
    "com.sg", "net.sg", "org.sg", "gov.sg",
    "co.id", "or.id", "web.id",
    "com.my", "net.my", "org.my",
    "com.ph", "net.ph", "org.ph",
    "com.vn", "net.vn", "org.vn",
    "co.kr", "or.kr", "go.kr",
    "com.hk", "org.hk", "gov.hk",
    "com.tw", "org.tw",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "co.il", "org.il",
    "com.tr", "net.tr", "org.tr",
    "co.ae", "net.ae", "org.ae",
    "com.sa", "net.sa", "org.sa",
    "com.ng", "co.za",
    # private / hosting suffixes (subdomain of these is not a registrable domain)
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app",
    "netlify.app", "herokuapp.com", "appspot.com", "firebaseapp.com",
    "blogspot.com", "web.app", "cloudfront.net", "s3.amazonaws.com",
    "azurewebsites.net", "cloudflare.net", "sharepoint.com",
}

# Single-label public suffixes (generic TLDs and common ccTLDs). If the final
# label is one of these, the registrable domain is the last two labels.
GENERIC_SUFFIXES = {
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "name",
    "pro", "museum", "coop", "aero", "jobs", "travel", "mobi", "asia",
    "cat", "tel", "xxx", "app", "dev", "page", "blog", "shop", "site",
    "online", "store", "link", "live", "news", "tv", "me", "ai", "app",
    # common ccTLDs (single-label suffixes)
    "in", "uk", "us", "ca", "au", "nz", "jp", "de", "fr", "eu", "ch", "se",
    "no", "dk", "nl", "be", "it", "es", "pl", "ru", "br", "mx", "ar", "cl",
    "co", "pe", "ve", "sa", "ae", "ng", "ke", "pk", "bd", "lk", "ph", "vn",
    "id", "my", "th", "tr", "ir", "kr", "hk", "tw", "sg", "my", "za", "eg",
    "gh", "ke", "mu", "au", "be", "bg", "hr", "cy", "cz", "dk", "ee", "fi",
    "gr", "hu", "ie", "is", "kg", "lt", "lu", "lv", "mc", "mt", "nl", "ro",
    "rs", "sk", "sm", "sr", "tl", "tw", "ua", "uy", "vn", "za",
}


def _public_suffix(host):
    """Return the public suffix (PSL-style) for a host.

    Rule: the public suffix is the rightmost label, UNLESS the last two or last
    three labels form a known multi-part suffix (e.g. co.in, co.uk, github.io).
    Unknown suffixes are treated as single-label (so registrable = last two).
    """
    labels = host.split(".")
    if len(labels) < 2:
        return host
    if len(labels) >= 3:
        three = ".".join(labels[-3:])
        if three in MULTI_PART_SUFFIXES:
            return three
    two = ".".join(labels[-2:])
    if two in MULTI_PART_SUFFIXES:
        return two
    # single-label suffix (generic TLD, ccTLD, or unknown -> registrable = last 2)
    return labels[-1]


def _is_ipv4(host):
    """True if host is a literal IPv4 address (all-numeric dotted quad)."""
    return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host or ""))


def _is_ipv6(host):
    """True if host is a literal IPv6 address (e.g. '::1', 'fe80::1')."""
    if not host or ":" not in host:
        return False
    try:
        import ipaddress
        ipaddress.IPv6Address(host)
        return True
    except Exception:
        return False


def _is_ip(host):
    """True if host is a literal IPv4 or IPv6 address."""
    return _is_ipv4(host) or _is_ipv6(host)


def _is_loopback(host):
    """True for localhost / IPv4 127.0.0.0/8 / IPv6 ::1 and ::.

    Loopback addresses point to the local machine and are NOT publicly
    accessible websites, so they must not be treated as phishing just because
    they lack a domain name or use an IP.
    """
    if not host:
        return False
    h = host.lower().strip().rstrip(".")
    if h == "localhost" or h == "localhost.localdomain":
        return True
    try:
        import ipaddress
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except Exception:
        return False


def _is_private_ip(host):
    """True for non-loopback private/reserved IP addresses (RFC1918, link-local,
    unique-local IPv6, etc.). These are NOT publicly routable and must NOT be
    auto-classified safe, but they are also not the same as a public phishing IP.

    Note: loopback (127.0.0.0/8, ::1) is excluded here -- it is handled by
    _is_loopback and gets its own 'Local Development Address' classification.
    """
    if not host:
        return False
    h = host.lower().strip().rstrip(".")
    # localhost is a name, not an IP; treat as loopback not private-IP
    if h == "localhost":
        return False
    try:
        import ipaddress
        ip = ipaddress.ip_address(h)
    except Exception:
        return False
    if ip.is_loopback:
        return False
    return bool(ip.is_private or ip.is_link_local or ip.is_reserved
                or ip.is_unspecified)


def _registered_domain(host):
    """PSL-aware registered (registrable) domain.

    The registrable domain = public suffix plus ONE label to its left.
    e.g. www.sbi.co.in -> sbi.co.in ; a.b.c.d.example.com -> example.com

    IP addresses (IPv4/IPv6) have no registrable domain, so the IP is returned
    verbatim (and reported as the host) rather than being mangled into a fake
    domain.
    """
    host = (host or "").lower().strip().rstrip(".")
    if not host:
        return ""
    if _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix = _public_suffix(host)
    suffix_labels = suffix.split(".")
    # one label to the LEFT of the public suffix is the registrable label
    start = len(labels) - len(suffix_labels) - 1
    if start < 0:
        start = 0
    return ".".join(labels[start:])


# ---------------------------------------------------------------------------
# Brand / official domain allow-list
# ---------------------------------------------------------------------------
SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "tiny.cc",
    "rebrand.ly", "is.gd", "buff.ly", "cutt.ly", "short.link", "shorturl.at",
    "rb.gy", "t.ly", "bit.do", "clck.ru", "u.to", "x.co",
    "s.id", "v.gd", "lnkd.in", "qr.ae", "mca.li",
}

# Brand -> official registered domains (and common subdomains). A URL containing
# a brand token on a domain that is NOT in this set is treated as impersonation.
BRAND_OFFICIAL_DOMAINS = {
    "sbi": {"sbi.co.in", "sbi.com", "sbicard.com", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcbank.net"},
    "icici": {"icicibank.com", "icici.com", "icici.co.in", "icicibank.net"},
    "paytm": {"paytm.com", "paytm.in"},
    "google": {"google.com", "google.co.in", "gmail.com", "youtube.com",
               "accounts.google.com", "google.co.uk"},
    "amazon": {"amazon.in", "amazon.com", "amazon.co.uk", "aws.amazon.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com",
                  "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com", "itunes.com"},
    "netflix": {"netflix.com"},
    "flipkart": {"flipkart.com"},
    "phonepe": {"phonepe.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "wikipedia": {"wikipedia.org", "wikimedia.org"},
}

BRAND_KEYWORDS = set(BRAND_OFFICIAL_DOMAINS.keys())


# ---------------------------------------------------------------------------
# Pattern groups (case-insensitive regex)
# ---------------------------------------------------------------------------
CREDENTIAL_PATTERNS = [
    r"\blogin\b", r"\bsign[\s-]?in\b", r"\bverify\b", r"\bverification\b",
    r"\bsecure\b", r"\baccount\b", r"\bpassword\b", r"\bpwd\b", r"\bpasscode\b",
    r"\bpin\b", r"\bcredential\b", r"\busers?\b", r"\bmembers?\b",
]
BANK_PAYMENT_PATTERNS = [
    r"\bbank\b", r"\bbanking\b", r"\bpayment\b", r"\bpay\b", r"\brefund\b",
    r"\btransfer\b", r"\bremit\b", r"\bbilling\b", r"\binvoice\b", r"\btransaction\b",
    r"\bcard\b", r"\bcredit\b", r"\bdebit\b", r"\bupi\b", r"\bwallet\b",
    r"\bnetbanking\b", r"\bbalance\b", r"\bdrawdown\b", r"\bsettle\b",
]
KYC_AADHAAR_PATTERNS = [
    r"\bkyc\b", r"\baadhaar\b", r"\baadhar\b", r"\bpan\b", r"\bvoter\b",
    r"\bration\b", r"\bdocument\b", r"\bidentity\b", r"\bverify\s+id\b",
]
OTP_UPI_PATTERNS = [
    r"\botp\b", r"\bonce\s*time\s*password\b", r"\busd\b", r"\bupi\b",
    r"\bupi\s*pin\b", r"\bpin\b", r"\bpassword\b", r"\bpasscode\b",
    r"\bcvv\b", r"\bbmi\b",
]
REWARDS_LOTTERY_PATTERNS = [
    r"\breward\b", r"\blottery\b", r"\bprize\b", r"\bgift\b", r"\bclaim\b",
    r"\bwinner\b", r"\bcashback\b", r"\bscratch\b", r"\bsweepstakes\b",
]
FINANCIAL_PATTERNS = [
    r"\bpayment\b", r"\brefund\b", r"\btransfer\b", r"\bremit\b", r"\bbilling\b",
    r"\binvoice\b", r"\btransaction\b", r"\bsettle\b",
]
CONTEXT_PATTERNS = [
    r"\bsupport\b", r"\bhelp\b", r"\bdesk\b", r"\bservice\b", r"\bupdate\b",
    r"\bmember\b", r"\bconfirm\b", r"\bsuspended\b", r"\baccount\b",
    r"\bsecurity\b", r"\balert\b", r"\bnotice\b", r"\bverify\b",
]
REDIRECT_PARAM_RE = re.compile(
    r"[?&](?:url|redirect|redirect_uri|redirect_url|next|continue|u|callback|"
    r"return|return_url|returnurl|rurl|target)=",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".click", ".loan", ".win", ".review", ".country",
    ".kim", ".work", ".date", ".stream", ".download", ".gq", ".ml", ".cf",
    ".ga", ".tk", ".ml", ".am", ".asia", ".bim", ".cfd", ".sx", ".tq",
    ".website", ".quest", ".support", ".cam", ".monster", ".sonics",
}
TEST_TLDS = {".test", ".example", ".invalid", ".localhost"}

# Known-abuse registrable domains (small static blocklist; not exhaustive)
SUSPICIOUS_REGISTRABLE = {
    "000webhostapp.com", "web.app", "github.io", "pages.dev", "workers.dev",
    "vercel.app", "netlify.app", "duckdns.org", "no-ip.org", "ddns.net",
    "zapier.com",  # host pattern; handled via private suffix below
}

# Weights (0-100 scale)
W_BRAND_IMPERSONATION = 45
W_LOOKALIKE = 45
W_IP_ADDRESS = 35
W_SHORTENER = 25
W_USERINFO = 25
W_PUNYCODE = 25
W_KYC_AADHAAR = 30
W_OTP_UPI_CREDENTIAL = 30
W_BANK_PAYMENT_LOGIN = 35
W_REWARDS_LOTTERY = 30
W_FINANCIAL = 20
W_LOGIN_VERIFY = 25
W_SUSPICIOUS_TLD = 15
W_SUSPICIOUS_REGISTRABLE = 30
W_SUBDOMAINS = 20
W_HYPHENS = 10
W_ENCODED = 15
W_REDIRECT = 20
W_LONG_URL = 10
W_COMPOUND_MULTI_STRONG = 15
W_CONTEXT_PER = 8
W_CONTEXT_CAP = 24


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _punycode_or_nonascii(host):
    """Return a description if host is punycode/IDN/non-ASCII, else None."""
    if not host:
        return None
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        return "non-ASCII / IDN (homograph risk)"
    if host.startswith("xn--") or ".xn--" in host:
        return "Punycode (xn--) encoded label"
    # confusable/homograph: non-ascii already caught above; also catch mixed
    # scripts that urlparse may pass through as ascii lookalikes via xn--
    return None


def _levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _tokens(domain):
    return set(re.split(r"[^a-z0-9]+", domain.lower())) - {"", "www"}


def _is_known_official(host, reg_domain):
    """True if host/reg_domain is an official domain or a subdomain of one."""
    for brand, officials in BRAND_OFFICIAL_DOMAINS.items():
        for od in officials:
            if host == od or host.endswith("." + od) or reg_domain == od:
                return True
    return False


def _brand_impersonation(host, reg_domain, full_url, sensitive_in_path):
    """Return (brand, reason) if a brand token appears on a non-official domain.

    Brand in host -> impersonation if reg domain not official.
    Brand only in path -> impersonation only if accompanied by sensitive context.
    """
    for brand in BRAND_KEYWORDS:
        officials = BRAND_OFFICIAL_DOMAINS.get(brand, set())
        if _is_known_official(host, reg_domain) and brand in full_url:
            # brand present but domain official -> not impersonation
            continue
        # brand as a token in the host
        host_tokens = _tokens(host)
        if brand in host_tokens:
            # brand in host but reg domain not official
            if not _is_known_official(host, reg_domain):
                return brand, (f"Brand '{brand}' appears in the host but the "
                               f"registered domain '{reg_domain}' is not official")
        # brand in path/query only -> impersonation on a non-official domain
        # (a brand name in the path of an unrelated domain is a suspicious
        # brand/domain combination, per requirements).
        if brand in full_url and brand not in _tokens(host):
            if not _is_known_official(host, reg_domain):
                return brand, (f"Brand '{brand}' appears in the URL path/query "
                               f"on non-official domain '{reg_domain}' "
                               f"(brand/domain mismatch)")
    return None, None


def _lookalike(host, reg_domain):
    """Detect a registrable domain edit-distance-close to an official domain.

    Skips domains that are themselves an official domain (of any brand) so a
    legitimate site is never flagged as a lookalike of a different brand.
    """
    # Never flag a domain that is itself official for some brand.
    if _is_known_official(host, reg_domain):
        return None, None, None
    best = None
    best_dist = None
    for brand, officials in BRAND_OFFICIAL_DOMAINS.items():
        for od in officials:
            if od == reg_domain:
                continue
            d = _levenshtein(reg_domain, od)
            if d <= 2 and d > 0:
                if best_dist is None or d < best_dist:
                    best_dist = d
                    best = (brand, od)
    if best:
        return best[0], best[1], best_dist
    return None, None, None


def _has_redirect_indicators(host, path, query, full_url):
    """Static (non-following) redirect indicators."""
    found = []
    if REDIRECT_PARAM_RE.search(full_url):
        found.append("Redirect/forward parameter present (not followed)")
    # encoded protocol-relative redirect: %2f%2f or %5c%5c
    decoded_path = unquote(path or "")
    if "//" in decoded_path[:4] or "%2f%2f" in (path or "").lower() \
            or "%5c%5c" in (path or "").lower():
        found.append("Encoded protocol-relative redirect (// or backslash pairs) in path")
    if full_url.lower().count("//") > 3:
        found.append("Multiple '//' separators (possible redirect chain in URL)")
    return found


def _group_match(patterns, text):
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


def _matching_patterns(patterns, text):
    return [p for p in patterns if re.search(p, text, re.IGNORECASE)]


def _malformed_response(url, reason, action):
    return {
        "url": url,
        "risk": f"Unverified - score 0/100",
        "classification": "Unverified",
        "score": 0,
        "detection_source": "Rule-based engine (threat intelligence unavailable)",
        "threat_intel": {"available": False, "matched": False, "matched_url": None,
                        "source": "none", "entry_count": 0, "downloaded": False,
                        "stale": False, "error": None},
        "reason": reason,
        "indicators": [reason],
        "suspicious_components": [],
        "host": "",
        "registered_domain": "",
        "public_suffix": "",
        "scheme": "",
        "is_known_official": False,
        "recommended_action": action,
        "limitation": ("Static heuristic analysis only; no live reputation, "
                       "ownership, or certificate verification was performed. "
                       "Submitted URLs are never opened, visited, or followed."),
    }


# ---------------------------------------------------------------------------
# Threat intelligence (OpenPhish community feed) integration
# ---------------------------------------------------------------------------
# The rule-based engine is unchanged. A locally cached, free OpenPhish feed is
# optionally consulted; an exact feed match escalates to Critical risk. The feed
# is loaded ONCE per process (in-process memo) and never on every scan, and the
# app never depends on it being available (it falls back to rule-based).
import threading as _threading

_feed_lock = _threading.Lock()
_feed_memo = {"loaded": False, "urls": None, "meta": None}


def _get_feed():
    """Return (urls_set, meta) using the cached OpenPhish feed.

    Loaded lazily once per process. On any failure returns (empty set, meta with
    available=False) so callers fall back to rule-based detection. Never raises.
    """
    with _feed_lock:
        if _feed_memo["loaded"]:
            return _feed_memo["urls"], _feed_memo["meta"]
    urls, meta = set(), {"available": False, "source": "none", "error": "not loaded",
                        "entry_count": 0}
    try:
        from backend.services import threat_intel
        urls, meta = threat_intel.get_phish_urls()
    except Exception:
        urls, meta = set(), {"available": False, "source": "none",
                            "error": "threat intel unavailable", "entry_count": 0}
    with _feed_lock:
        _feed_memo["urls"] = urls
        _feed_memo["meta"] = meta
        _feed_memo["loaded"] = True
    return urls, meta


def _feed_match(url, feed_urls):
    """Exact (normalized) match against a feed set, delegating to threat_intel."""
    try:
        from backend.services.threat_intel import match_feed
        return match_feed(url, feed_urls)
    except Exception:
        return None


def reset_feed_cache():
    """Clear the in-process feed memo (used by tests / explicit refresh)."""
    global _feed_memo
    with _feed_lock:
        _feed_memo = {"loaded": False, "urls": None, "meta": None}


def inspect_url(url, phish_feed=None):
    """Inspect a URL and return a unified risk assessment dict.

    phish_feed: optional iterable of known-phishing URLs (feed). If None, the
    cached OpenPhish feed is loaded lazily (once per process). The rule-based
    engine always runs; a feed exact-match escalates to Critical risk.
    """
    raw = url if url is not None else ""
    url = str(raw).strip()
    if not url:
        return _malformed_response(
            "", "Empty URL",
            "Please provide a URL to inspect.")

    if any(ch in url for ch in ["\n", "\r", "\t"]):
        return _malformed_response(url, "Malformed URL (contains whitespace/control chars)",
                                   "Please enter a single valid HTTP or HTTPS address.")

    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
    except Exception:
        return _malformed_response(url, "Malformed URL (unparseable)",
                                   "Unable to parse the URL. Please check the address.")

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return _malformed_response(url,
                                   f"Malformed URL (unsupported scheme '{scheme or 'none'}')",
                                   "Only HTTP and HTTPS URLs can be inspected.")

    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    full = url.lower()

    if not host:
        return _malformed_response(url, "Malformed URL (missing host)",
                                   "The URL does not contain a valid domain/host.")

    # Reject hosts that contain whitespace or characters that cannot appear in a
    # real DNS hostname (e.g. "not a url at all" parsed as a netloc). These are
    # malformed input, not a legitimate unknown domain, and must not be reported
    # with a bogus registrable domain and empty indicators. Colons are permitted
    # only for IPv6 literals (e.g. ::1), which urlparse reports without brackets.
    if _is_ipv6(host):
        pass  # IPv6 literal: colons/brackets are valid
    elif re.search(r"[\s/\\?#\[\]@^|{}\"',;:<>]", host):
        return _malformed_response(
            url, "Malformed URL (invalid host characters)",
            "The URL contains characters that cannot appear in a domain name. "
            "Please check the address.")

    # Normalize IDN/punycode host for analysis if possible
    analysis_host = host
    try:
        if idna is not None and not host.isascii():
            analysis_host = idna.encode(host).decode("ascii")
    except Exception:
        analysis_host = host

    reg_domain = _registered_domain(analysis_host)
    public_suffix = _public_suffix(analysis_host)

    indicators = []
    components = []
    strong_count = 0
    score = 0

    def add(indicator, weight, comp=None):
        nonlocal score, strong_count
        indicators.append(indicator)
        score += weight
        if comp is not None:
            components.append(comp)

    official = _is_known_official(analysis_host, reg_domain)

    # --- Threat intelligence: exact match against a (cached) phishing feed ---
    # The rule-based engine is authoritative for indicators; a feed exact-match
    # escalates the final verdict to Critical risk. If the feed is unavailable
    # we simply use rule-based and mark threat_intel unavailable.
    feed_urls = phish_feed
    feed_meta = {"available": False, "source": "none", "error": "no feed supplied",
                 "entry_count": 0, "downloaded": False, "stale": False}
    if feed_urls is None:
        try:
            feed_urls, feed_meta = _get_feed()
        except Exception:
            feed_urls, feed_meta = set(), {"available": False, "source": "none",
                                          "error": "threat intel unavailable",
                                          "entry_count": 0}
    else:
        feed_urls = set(feed_urls)
        if feed_urls:
            feed_meta = {"available": True, "source": "provided", "error": None,
                         "entry_count": len(feed_urls), "downloaded": False,
                         "stale": False}
        else:
            feed_meta = {"available": False, "source": "none", "error": "empty feed",
                         "entry_count": 0, "downloaded": False, "stale": False}
    feed_match = None
    if feed_urls:
        feed_match = _feed_match(url, feed_urls)

    # Sensitive context in path/query (for brand-in-path and banking login detection)
    sensitive_text = f"{path}?{query}"
    sensitive_in_path = _group_match(
        CREDENTIAL_PATTERNS + BANK_PAYMENT_PATTERNS + KYC_AADHAAR_PATTERNS +
        OTP_UPI_PATTERNS + REWARDS_LOTTERY_PATTERNS + CONTEXT_PATTERNS,
        sensitive_text)

# 1. IP-address host (loopback vs public/private)
    # Loopback (localhost / 127.0.0.1 / ::1) points to the user's own machine
    # and is NOT a publicly accessible website: do NOT penalize it as phishing.
    # Private/reserved IPs (RFC1918 etc.) are still not treated as safe but are
    # flagged separately; public IP detection is preserved.
    is_local_development = _is_loopback(analysis_host)
    is_private_ip = _is_private_ip(analysis_host)
    if is_local_development:
        # localhost / 127.0.0.0/8 / ::1 : informational only, no phishing penalty.
        add("Local loopback address (points to this computer, not a public site)",
            0,
            {"type": "host", "value": analysis_host,
             "reason": "Loopback/locally-resolving address; not a public website"})
    elif _is_ip(analysis_host):
        add("IP address used as host (no domain name)", W_IP_ADDRESS,
            {"type": "host", "value": analysis_host,
             "reason": ("Private/reserved IP address (not publicly routable)"
                        if is_private_ip else
                        "IP address used instead of a domain name")})
        strong_count += 1

    # 2. @ userinfo abuse
    if "@" in url:
        add("Contains '@' (userinfo / credential obfuscation)", W_USERINFO,
            {"type": "userinfo", "value": "@",
             "reason": "Userinfo section can obscure the real host"})
        strong_count += 1

    # 3. Punycode / homograph / IDN
    puny = _punycode_or_nonascii(analysis_host)
    if puny:
        add(f"Punycode / IDN / homograph domain ({puny})", W_PUNYCODE,
            {"type": "homograph", "value": analysis_host,
             "reason": "Encoded or non-ASCII labels can disguise a brand"})
        strong_count += 1

    # 4. URL shortener
    if analysis_host in SHORTENER_HOSTS:
        add("URL shortener (final destination hidden)", W_SHORTENER,
            {"type": "shortener", "value": analysis_host,
             "reason": "Shortening services obscure the destination"})
        strong_count += 1

    # 5. Suspicious registrable domain (blocklist)
    #    For free-hosting suffixes (e.g. vercel.app, github.io, pages.dev) the
    #    registrable domain is computed as <subdomain>.vercel.app, so also match
    #    on the public suffix itself to catch phishing subdomains hosted there.
    _suspicious_host = None
    if reg_domain in SUSPICIOUS_REGISTRABLE:
        _suspicious_host = reg_domain
    elif public_suffix in SUSPICIOUS_REGISTRABLE:
        _suspicious_host = public_suffix
    if _suspicious_host and reg_domain not in GENERIC_SUFFIXES:
        add(f"Known-abuse / free-hosting domain: {_suspicious_host}",
            W_SUSPICIOUS_REGISTRABLE,
            {"type": "registrable", "value": _suspicious_host,
             "reason": "Domain is commonly used for abuse/hosting"})

    # 6. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if analysis_host.endswith(tld):
            add(f"Unusual top-level domain: {tld}", W_SUSPICIOUS_TLD,
                {"type": "tld", "value": tld,
                 "reason": "TLD frequently abused for phishing"})
            break

    # 7. Excessive / misleading subdomains
    labels = analysis_host.split(".")
    if len(labels) > 4:
        add("Excessive subdomain count", W_SUBDOMAINS,
            {"type": "host", "value": analysis_host,
             "reason": "Too many subdomains can mask the real domain"})
    # brand in a subdomain while reg domain differs (misleading subdomain)
    brand_in_sub, brand_reason = _brand_impersonation(
        analysis_host, reg_domain, full, sensitive_in_path)
    if brand_in_sub:
        add(f"Brand impersonation: {brand_reason}", W_BRAND_IMPERSONATION,
            {"type": "brand_impersonation", "brand": brand_in_sub,
             "domain": reg_domain, "host": analysis_host, "reason": brand_reason})
        strong_count += 1

    # 8. Lookalike domain (typosquat / similar to official)
    look_brand, look_od, look_dist = _lookalike(analysis_host, reg_domain)
    if look_brand:
        add(f"Lookalike domain: '{reg_domain}' closely resembles official "
            f"'{look_od}' (distance {look_dist}) for '{look_brand}'", W_LOOKALIKE,
            {"type": "lookalike", "brand": look_brand, "domain": reg_domain,
             "official": look_od, "reason": "Domain is similar to an official domain"})
        strong_count += 1

    # 9. Credential / banking / KYC / OTP / rewards keyword groups.
    #    These are suppressed entirely on KNOWN OFFICIAL domains (normal there).
    if not official:
        if _group_match(BANK_PAYMENT_PATTERNS, full) and \
                _group_match(CREDENTIAL_PATTERNS, full):
            add("Banking/payment credential capture pattern "
                "(bank/payment + login/verify/account)", W_BANK_PAYMENT_LOGIN,
                {"type": "credential", "value": sensitive_text[:80],
                 "reason": "Combination of banking/payment and credential terms"})
            strong_count += 1
        if _group_match(KYC_AADHAAR_PATTERNS, full):
            add("Fake KYC / Aadhaar / identity update pattern", W_KYC_AADHAAR,
                {"type": "kyc", "value": sensitive_text[:80],
                 "reason": "KYC/identity update solicitation"})
            strong_count += 1
        if _group_match(OTP_UPI_PATTERNS, full):
            add("OTP / UPI PIN / password / CVV collection pattern",
                W_OTP_UPI_CREDENTIAL,
                {"type": "otp", "value": sensitive_text[:80],
                 "reason": "Request for OTP/UPI PIN/credentials"})
            strong_count += 1
        if _group_match(REWARDS_LOTTERY_PATTERNS, full):
            add("Fake rewards / lottery / prize / gift claim pattern",
                W_REWARDS_LOTTERY,
                {"type": "reward", "value": sensitive_text[:80],
                 "reason": "Prize/reward claim solicitation"})
            strong_count += 1
        fin = _matching_patterns(FINANCIAL_PATTERNS, full)
        if fin:
            add("Financial transaction terms: " + ", ".join(fin),
                min(W_FINANCIAL * len(fin), 40),
                {"type": "financial", "value": ", ".join(fin),
                 "reason": "Financial terminology on non-official domain"})
        if _group_match(CREDENTIAL_PATTERNS, full):
            add("Suspicious login / credential / verification pattern",
                W_LOGIN_VERIFY,
                {"type": "credential", "value": sensitive_text[:80],
                 "reason": "Login/verify/secure language on non-official domain"})
        ctx = _matching_patterns(CONTEXT_PATTERNS, full)
        if ctx:
            add("Suspicious context terms: " + ", ".join(ctx[:6]),
                min(W_CONTEXT_PER * len(ctx), W_CONTEXT_CAP),
                {"type": "context", "value": ", ".join(ctx[:6]),
                 "reason": "Contextual warning/support language"})

    # 10. Encoded / unusual structures
    decoded_path = unquote(path or "")
    decoded_query = unquote(query or "")
    decoded_all = (decoded_path + "?" + decoded_query).lower()
    # Flag encoding that hides a redirect/credential target or double-encoding,
    # not ordinary percent-encoding (which is common and benign).
    suspicious_encoding = False
    if "%25" in (path + query).lower():  # double-encoded
        suspicious_encoding = True
    if "//" in decoded_all[:4] or "@" in decoded_all[:4]:
        suspicious_encoding = True
    if "%2f%2f" in (path + query).lower() or "%5c%5c" in (path + query).lower():
        suspicious_encoding = True
    if suspicious_encoding:
        add("Suspicious encoding / hidden redirect payload", W_ENCODED,
            {"type": "encoding", "value": (path + query)[:80],
             "reason": "Encoding may hide a redirect or credential target"})
    if unquote(path).lower().startswith("//") or "//" in unquote(path)[:4]:
        add("Protocol-relative or double-slash path (possible redirect)", W_REDIRECT,
            {"type": "redirect", "value": path[:80],
             "reason": "Possible redirect to another origin"})

    # 11. Redirect indicators (static, not followed)
    for ind in _has_redirect_indicators(analysis_host, path, query, full):
        add(ind, W_REDIRECT, {"type": "redirect", "value": ind,
                              "reason": "Redirect/forward indicator in URL string"})

    # 12. Multiple hyphens in the registered domain
    if reg_domain.count("-") > 2:
        add("Multiple hyphens in registered domain", W_HYPHENS,
            {"type": "host", "value": reg_domain,
             "reason": "Hyphen-heavy domains are common in phishing"})

    # 13. Long URL
    if len(url) > 120:
        add("Unusually long URL", W_LONG_URL,
            {"type": "host", "value": "length",
             "reason": "Excessively long URL can obscure destination"})

    # 14. Compound bonus: multiple strong indicators
    if strong_count >= 2:
        add("Multiple strong malicious indicators combined", W_COMPOUND_MULTI_STRONG,
            {"type": "compound", "value": f"{strong_count} strong",
             "reason": "Several strong signals present together"})

    # Clamp
    score = max(0, min(100, score))

    # A URL shortener hides the destination, so it can never be treated as
    # established-safe: floor it at Medium (suspicious) even without other
    # signals. This is a real risk factor (hidden destination), not inflation.
    if analysis_host in SHORTENER_HOSTS and score < 30:
        score = 30
        if not any("shortener" in i.lower() for i in indicators):
            indicators.insert(0, "URL shortener (final destination hidden)")

    # --- Threat-intel escalation: exact feed match -> Critical risk ---
    # A verified feed entry is a strong, independent signal; it escalates the
    # verdict regardless of the rule-based score (but the rule-based indicators
    # are still returned and shown as reasons).
    if feed_match:
        if not any("matched a known phishing" in i.lower() for i in indicators):
            indicators.insert(0, "URL matched a known phishing entry in the OpenPhish community feed")
        components.insert(0, {"type": "threat_intel", "value": feed_match,
                             "reason": "Exact match in OpenPhish phishing feed"})
        score = 100

    # ---- Classification (public-safety taxonomy) ----
    if feed_match:
        classification = "Critical risk"
    elif is_local_development:
        # Local loopback (localhost / 127.0.0.1 / ::1): separate classification.
        # It is not a public website and is not phishing, but it is also not a
        # publicly resolvable site, so it is reported distinctly (not "Low/safe"
        # in the public sense, and not phishing).
        classification = "Local Development Address"
    elif score >= 80:
        classification = "Critical risk"
    elif score >= 60:
        classification = "High risk"
    elif score >= 30:
        classification = "Medium risk"
    elif official:
        # Positive legitimacy evidence: known official domain, no strong/moderate
        # suspicious signals. NOT "verified" - just lowest static suspicion.
        classification = "Low risk"
    else:
        # Insufficient evidence: no strong signal, but domain is not a known
        # official domain. Unknown domains must NOT be auto-safe.
        classification = "Unverified"

    # Recommended action
    if classification == "Critical risk":
        action = ("Do not open this link. Multiple strong phishing indicators "
                  "are present. Do not enter credentials. Report and delete the message.")
    elif classification == "High risk":
        action = ("Avoid opening this link. Strong phishing indicators are "
                  "present. Do not enter credentials; verify via official channels.")
    elif classification == "Medium risk":
        action = ("Exercise caution. Suspicious indicators are present. Avoid "
                  "entering credentials; verify through an official source.")
    elif classification == "Low risk":
        action = ("No strong static indicators detected and the domain is a known "
                  "official domain. Still avoid entering credentials on unlinked "
                  "pages; verify the sender independently.")
    elif classification == "Local Development Address":
        action = ("This is a local loopback/localhost address (e.g. localhost, "
                  "127.0.0.1, ::1). It points to this computer and is not a "
                  "publicly accessible website, so it is not treated as phishing. "
                  "Only access it if you intended to run something locally; do not "
                  "expose it to the internet.")
    else:  # Unverified
        action = ("Unable to establish legitimacy from static analysis (no live "
                  "reputation data). Do not treat as safe. Avoid entering "
                  "credentials; verify the domain/sender independently.")

    risk = f"{classification} - score {score}/100"

    # Detection provenance + threat-intel status (safe, no internals/secrets).
    if feed_match:
        detection_source = "OpenPhish + Rule-based engine"
    elif feed_meta.get("available"):
        detection_source = "Rule-based engine (+ OpenPhish feed checked, no match)"
    else:
        detection_source = "Rule-based engine (threat intelligence unavailable)"

    threat_intel_info = {
        "available": bool(feed_meta.get("available")),
        "matched": bool(feed_match),
        "matched_url": feed_match,
        "source": feed_meta.get("source", "none"),
        "entry_count": int(feed_meta.get("entry_count", 0) or 0),
        "downloaded": bool(feed_meta.get("downloaded", False)),
        "stale": bool(feed_meta.get("stale", False)),
        "error": feed_meta.get("error"),
    }

    # Single human-readable reason for the final verdict.
    if feed_match:
        reason = "URL matched a known phishing entry in the OpenPhish community feed."
    elif indicators and indicators[0] != "No obvious static indicators found":
        reason = "Flagged by rule-based heuristics: " + indicators[0]
    else:
        reason = "No strong rule-based indicator detected."

    limitation_text = ("Static heuristic analysis plus, when available, an exact "
                       "match against a cached free OpenPhish community feed. No "
                       "live reputation, ownership, or certificate verification was "
                       "performed. Submitted URLs are never opened, visited, or "
                       "followed (no redirects). Unverified does not mean safe or "
                       "malicious. Feed absence does not imply safe.")

    return {
        "url": url,
        "risk": risk,
        "classification": classification,
        "score": score,
        "detection_source": detection_source,
        "threat_intel": threat_intel_info,
        "reason": reason,
        "indicators": indicators if indicators else ["No obvious static indicators found"],
        "suspicious_components": components,
        "host": analysis_host,
        "registered_domain": reg_domain,
        "public_suffix": public_suffix,
        "scheme": scheme,
        "is_known_official": official,
        "recommended_action": action,
        "limitation": limitation_text,
    }
