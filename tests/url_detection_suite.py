"""
Labelled test suite for SafeGuard web URL detection (Phase 4).

Each case has a ground-truth label. We map predicted classification to a binary
"malicious/suspicious" decision for the confusion matrix:
  - malicious/suspicious (positive) = High risk, Critical risk, Medium risk
  - not-flagged (negative)        = Low risk, Unverified
Unverified is treated as NOT confirmed malicious (we cannot establish), but it is
reported separately so false negatives (malicious shown as safe/low) are explicit.

A case is a FALSE NEGATIVE (security failure) if ground-truth is malicious and the
prediction is Low risk or Unverified-with-no-indicators. Unverified on a known-
malicious URL is counted as a false negative for the binary matrix but reported
clearly.
"""
import sys, os, json
sys.path.insert(0, r'C:\Users\ADMIN\OneDrive\Desktop\SafeGuard AI')
from backend.services.url_service import inspect_url

# label: 'malicious' or 'legit'
CASES = [
    # ---- Legitimate official domains (should be Low / not flagged) ----
    ("https://www.sbi.co.in/", "legit"),
    ("https://www.google.com/", "legit"),
    ("https://www.amazon.in/", "legit"),
    ("https://www.wikipedia.org/", "legit"),
    ("https://online.sbi.co.in/login", "legit"),
    ("https://www.google.com/accounts/Login", "legit"),
    ("https://accounts.google.com/signin", "legit"),
    ("https://www.hdfcbank.com/logout", "legit"),
    ("https://www.paytm.com/login", "legit"),
    ("https://internetbanking.icici.co.in/accounts/", "legit"),
    ("https://www.paypal.com/signin", "legit"),
    ("https://www.microsoft.com/en-us/", "legit"),

    # ---- Fake banking / phishing ----
    ("https://sbi-secure-login.test/", "malicious"),
    ("https://account-verification.test/sbi/", "malicious"),
    ("https://hdfc.netbank-verify.top/", "malicious"),
    ("https://icici-verify-account.xyz/", "malicious"),
    ("https://sbi.co.in.evil.com/login", "malicious"),
    ("https://sbi.co.in.secure-login.top/", "malicious"),
    ("https://bank-account-blocked.test/login/", "malicious"),

    # ---- Fake payment ----
    ("https://secure-payment.test/upi/refund", "malicious"),
    ("https://paypal-secure-verify.xyz/", "malicious"),
    ("https://update-billing-details.info/payment", "malicious"),
    ("https://confirm-payment-now.click/", "malicious"),

    # ---- Fake KYC / Aadhaar ----
    ("https://aadhaar-services.test/update/", "malicious"),
    ("https://update-kyc-verify.xyz/", "malicious"),
    ("https://aadhaar-update-gov.in.verify.click/", "malicious"),

    # ---- Fake rewards / lottery ----
    ("https://rewards-center.test/member/claim", "malicious"),

    # ---- Brand impersonation ----
    ("https://customer-support.test/paytm/", "malicious"),
    ("https://amaz0n.in-secure.xyz/", "malicious"),
    ("https://netflix-billing-verify.top/", "malicious"),

    # ---- OTP / credential collection ----
    ("https://otp-verification-required.test/confirm/", "malicious"),

    # ---- Suspicious subdomains / misleading ----
    ("https://sbi.co.in.secure-verify.test/", "malicious"),
    ("https://accounts.google.com.evil.com/login", "malicious"),
    ("https://sbi.verify.account-update.test/", "malicious"),

    # ---- Punycode / homograph ----
    ("https://xn--sbi-4c6b.test/login", "malicious"),
    ("https://xn--paytm-xkv.test/otp", "malicious"),

    # ---- IP address ----
    ("https://192.168.1.1/verify/otp", "malicious"),
    ("http://10.0.0.5/payment", "malicious"),

    # ---- URL shorteners (destination hidden -> suspicious/unverified) ----
    ("https://bit.ly/abc123", "malicious"),
    ("https://tinyurl.com/y9abcde", "malicious"),

    # ---- Redirect indicators ----
    ("https://evil.com/redirect?url=https://sbi-secure-login.test/", "malicious"),
    ("https://safe-link.xyz/go?to=https://paytm-secure-verify.xyz/", "malicious"),

    # ---- Unknown domains (cannot establish legitimacy -> Unverified) ----
    ("https://unknown-site-abc123.com/page", "legit"),   # no malicious signal; unknown
    ("https://random-blog-9982.net/post", "legit"),
    ("https://some-blog.example.org/article", "legit"),

    # ---- Malformed / unparseable (Unverified) ----
    ("", "legit"),
    ("http://", "legit"),
    ("https://exa mple.com", "legit"),
    ("ftp://example.com/file", "legit"),
]


def predict_category(url):
    # Rule-only (deterministic): feed integration is covered by dedicated tests.
    r = inspect_url(url, phish_feed=set())
    return r["classification"], r


def binary_pred(classification):
    # malicious/suspicious = High, Critical, Medium
    if classification in ("High risk", "Critical risk", "Medium risk"):
        return 1
    return 0  # Low risk, Unverified


def main():
    tp = fp = fn = tn = 0
    unverified_malicious = 0
    rows = []
    print("-" * 100)
    print("%-6s %-62s %-14s %-14s %s" % ("#", "URL", "GROUND TRUTH", "PREDICTED", "RESULT"))
    print("-" * 100)
    for i, (url, label) in enumerate(CASES, 1):
        cls, r = predict_category(url)
        # For known-malicious URLs, Unverified still counts as not-confirmed-malicious
        pred_binary = binary_pred(cls)
        gt_binary = 1 if label == "malicious" else 0
        result = ""
        if label == "malicious":
            if cls in ("High risk", "Critical risk", "Medium risk"):
                result = "TP (flagged)"
                tp += 1
            else:
                result = "FALSE NEGATIVE"
                fn += 1
                if cls == "Unverified":
                    unverified_malicious += 1
        else:
            if cls in ("High risk", "Critical risk", "Medium risk"):
                result = "FALSE POSITIVE"
                fp += 1
            else:
                result = "TN (not flagged)"
                tn += 1
        rows.append((i, url[:62], label, cls, r["score"], result))
        print("%-6d %-62s %-14s %-14s %s" % (i, url[:62], label, cls, result))
        if cls == "Unverified" and label == "malicious":
            print("      -> Unverified on malicious URL (indicates unknown destination / cannot confirm)")

    print("-" * 100)
    total = len(CASES)
    print("\n==== BINARY CONFUSION MATRIX (rows=true, cols=pred; 1=malicious/suspicious, 0=not) ====")
    print("                 pred=0(not)   pred=1(malicious)")
    print("  true=0 (legit)   TN=%3d        FP=%3d" % (tn, fp))
    print("  true=1 (malicious) FN=%3d        TP=%3d" % (fn, tp))
    print("\n  TP=%d FP=%d FN=%d TN=%d  (total=%d)" % (tp, fp, fn, tn, total))
    print("  Unverified-on-malicious (cannot confirm): %d" % unverified_malicious)

    acc = (tp + tn) / total if total else 0
    prec = tp / (tp + fp) if (tp + fp) else 0
    rec = tp / (tp + fn) if (tp + fn) else 0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0
    print("\n  Accuracy : %.4f" % acc)
    print("  Precision: %.4f" % prec)
    print("  Recall   : %.4f" % rec)
    print("  F1-score : %.4f" % f1)

    # Per-category breakdown
    print("\n==== PER-CATEGORY ====")
    from collections import defaultdict, Counter
    by_cat = defaultdict(lambda: {"n": 0, "flagged": 0, "false_neg": 0, "false_pos": 0})
    for i, url, label, cls, score, result in rows:
        # category from URL features
        by_cat[label]["n"] += 1
        if label == "malicious" and cls not in ("High risk", "Critical risk", "Medium risk"):
            by_cat[label]["false_neg"] += 1
        if label == "legit" and cls in ("High risk", "Critical risk", "Medium risk"):
            by_cat[label]["false_pos"] += 1
    for k, v in by_cat.items():
        print("  %-10s n=%2d  false_neg=%d  false_pos=%d" % (k, v["n"], v["false_neg"], v["false_pos"]))

    # Save results for the report
    out = {
        "total": total, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "unverified_malicious": unverified_malicious,
        "accuracy": acc, "precision": prec, "recall": rec, "f1": f1,
        "rows": [{"n": i, "url": u, "truth": l, "pred": c, "score": s, "result": r}
                 for (i, u, l, c, s, r) in rows],
    }
    with open(r"C:\Users\ADMIN\AppData\Local\Temp\kilo/url_suite_results.json", "w") as f:
        json.dump(out, f, indent=2)

    # Assertions for the key security requirements
    print("\n==== SECURITY ASSERTIONS ====")
    checks = []
    def check(name, cond):
        checks.append((name, bool(cond)))
        print(("PASS" if cond else "FAIL"), "-", name)

    check("No malicious URL predicted Low risk",
          all(not (l == "malicious" and c == "Low risk") for (_, _, l, c, _, _) in rows))
    check("No legit official domain predicted High/Critical (no false positives on known-good)",
          all(not (l == "legit" and c in ("High risk", "Critical risk"))
              for (_, uu, l, c, _, _) in rows
              if not uu.startswith("https://bit") and not uu.startswith("https://tinyurl")))
    check("All punycode/homograph cases flagged High+",
          all(c in ("High risk", "Critical risk") for (_, u, l, c, _, _) in rows
              if "xn--" in u))
    check("All IP cases flagged suspicious (Medium+; never Low/Unverified)",
          all(c in ("High risk", "Critical risk", "Medium risk") for (_, u, l, c, _, _) in rows
              if any(x in u for x in ["192.168.1.1", "10.0.0.5"])))
    check("Unknown domains are Unverified (not Low/safe)",
          all(c == "Unverified" for (_, u, l, c, _, _) in rows
              if u in ("https://unknown-site-abc123.com/page",
                       "https://random-blog-9982.net/post",
                       "https://some-blog.example.org/article")))
    check("Malformed inputs are Unverified (not Low/safe)",
          all(c == "Unverified" for (_, u, l, c, _, _) in rows
              if u in ("", "http://", "https://exa mple.com", "ftp://example.com/file")))
    check("Official domain with login/secure path stays Low (no keyword false positive)",
          inspect_url("https://online.sbi.co.in/login")["classification"] == "Low risk"
          and inspect_url("https://www.google.com/accounts/Login")["classification"] == "Low risk")

    print("\n==== SUMMARY ====")
    failed = [n for n, ok in checks if not ok]
    print("%d/%d assertions passed" % (len(checks) - len(failed), len(checks)))
    if failed:
        print("FAILURES:", failed)
        sys.exit(1)
    print("ALL SECURITY ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
