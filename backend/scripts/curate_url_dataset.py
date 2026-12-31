"""
Step 2: Collect and prepare larger URL datasets.

Sources (free, string-only -- URLs are NEVER opened/visited/fetched):
  - datasets/url/raw/openphish_feed.txt : OpenPhish community feed (malicious/phishing)
  - datasets/url/raw/top-1m.csv         : Tranco top-1m domain ranking (benign)

Pipeline:
  1. Parse both sources.
  2. Normalize + validate (http/https, parseable host, no whitespace/control
     characters, syntactically valid host). Invalid records are skipped and counted.
  3. Deduplicate by normalized URL. If the same URL appears in both malicious
     and benign sources, the malicious label wins (recorded).
  4. Label: OpenPhish -> 1 (malicious), Tranco -> 0 (benign).
  5. Split by REGISTERED DOMAIN (not by URL) so a domain never appears in more
     than one split -> no train/val/test leakage. Stratified by label at the
     domain level, deterministic (seed 42).
  6. Write:
       datasets/url/malicious_urls.csv   (all curated malicious, pre-split)
       datasets/url/benign_urls.csv      (all curated benign, pre-split)
       datasets/url/url_train.csv / url_val.csv / url_test.csv
       datasets/url/curation_report.txt

Columns: url,label,source,registered_domain

Notes on data provenance:
  - OpenPhish entries are used verbatim (full URLs from the feed).
  - Tranco entries are real registered domains from the ranking; the canonical
    root URL https://<domain>/ is formed for each (documented transformation,
    not invented records). Only the first BENIGN_CAP domains are included to
    keep the dataset evaluation-sized.
"""
import csv
import os
import random
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# Reuse the project's PSL-aware registered-domain logic for consistent splitting.
from backend.services.url_service import _registered_domain

RAW_DIR = "datasets/url/raw"
OUT_DIR = "datasets/url"
SEED = 42
BENIGN_CAP = 20000
MALICIOUS_CAP = None  # None = include all OpenPhish entries

RATIOS = (0.70, 0.15, 0.15)  # train / val / test

_INVALID_HOST_RE = re.compile(r"[\s/\\?#\[\]@^|{}\"',;:<>]")


def parse_openphish(path):
    """Parse OpenPhish feed (plain URL lines or JSON-lines with a 'url' key)."""
    urls = []
    if not os.path.exists(path):
        return urls
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line:
                continue
            if "url" in line.lower() and "{" in line:
                try:
                    import json
                    obj = json.loads(line)
                    cand = obj.get("url") or obj.get("phish") or ""
                except Exception:
                    cand = ""
            else:
                cand = line
            if cand:
                urls.append(str(cand).strip())
    return urls


def parse_tranco(path, cap=None):
    """Parse Tranco top-1m.csv (rank,domain). Returns canonical root URLs."""
    urls = []
    if not os.path.exists(path):
        return urls
    with open(path, encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 2:
                continue
            domain = row[1].strip()
            if not domain or domain.startswith("#"):
                continue
            urls.append("https://" + domain + "/")
            if cap and len(urls) >= cap:
                break
    return urls


def normalize(url):
    """Normalize a URL for deduplication: strip scheme default/trailing slash/'?'."""
    u = url.strip().lower()
    # remove trailing slash or '?' (keep meaningful query)
    if u.endswith("?"):
        u = u[:-1]
    if u.endswith("/"):
        u = u[:-1]
    return u


def validate(url):
    """Return (ok, reason). Never fetches anything."""
    if not url:
        return False, "empty"
    if any(ch in url for ch in "\r\n\t "):
        return False, "whitespace/control chars"
    if "://" not in url:
        return False, "missing scheme"
    # crude but sufficient static validation (no network)
    if not re.match(r"^https?://[^\s/\\?#]+", url):
        return False, "invalid authority"
    try:
        from urllib.parse import urlparse
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return False, "unsupported scheme"
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return False, "missing host"
        if _INVALID_HOST_RE.search(host):
            return False, "invalid host characters"
        if len(host) > 253:
            return False, "host too long"
        return True, ""
    except Exception as e:
        return False, f"parse error: {e}"


def split_by_domain(records, seed=SEED, ratios=RATIOS):
    """Split records by registered domain, stratified by label, no leakage."""
    by_domain = defaultdict(lambda: {"urls": [], "labels": []})
    for rec in records:
        dom = rec.get("registered_domain") or ("ip:" + rec["url"])
        by_domain[dom]["urls"].append(rec)
        by_domain[dom]["labels"].append(rec["label"])

    domains = []
    for dom, d in by_domain.items():
        dom_label = Counter(d["labels"]).most_common(1)[0][0]
        domains.append((dom, dom_label, d["urls"]))

    malicious = sorted([x for x in domains if x[1] == 1], key=lambda x: x[0])
    benign = sorted([x for x in domains if x[1] == 0], key=lambda x: x[0])
    random.Random(seed).shuffle(malicious)
    random.Random(seed + 1).shuffle(benign)

    def allocate(lst):
        n = len(lst)
        n_tr = int(round(n * ratios[0]))
        n_val = int(round(n * ratios[1]))
        return lst[:n_tr], lst[n_tr:n_tr + n_val], lst[n_tr + n_val:]

    tr_m, va_m, te_m = allocate(malicious)
    tr_b, va_b, te_b = allocate(benign)

    def emit(mal_group, ben_group):
        out = []
        for _, _, urls in mal_group + ben_group:
            out.extend(urls)
        return out

    return {
        "train": emit(tr_m, tr_b),
        "val": emit(va_m, va_b),
        "test": emit(te_m, te_b),
    }


def write_csv(path, rows, fieldnames=("url", "label", "source", "registered_domain")):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    report = []
    print("=" * 70)
    print("SafeGuard web URL dataset curation (Step 2)")
    print("=" * 70)

    # --- Parse sources ---
    malicious_raw = parse_openphish(os.path.join(RAW_DIR, "openphish_feed.txt"))
    benign_raw = parse_tranco(os.path.join(RAW_DIR, "top-1m.csv"), cap=BENIGN_CAP)
    print(f"Parsed: malicious(OpenPhish)={len(malicious_raw)}  benign(Tranco)={len(benign_raw)}")

    # --- Validate + label + dedup ---
    seen = {}
    skipped = Counter()
    conflicts = []

    def ingest(urls, label, source, cap=None):
        for u in urls[:cap] if cap else urls:
            ok, reason = validate(u)
            if not ok:
                skipped[reason] += 1
                continue
            key = normalize(u)
            if key in seen:
                prev = seen[key]
                if prev["label"] != label:
                    conflicts.append((key, prev["label"], label))
                    # malicious wins
                    if label == 1:
                        prev["label"] = 1
                        prev["source"] = prev["source"] + "+malicious"
                continue
            from urllib.parse import urlparse
            try:
                host = urlparse(u).hostname or ""
                host = host.lower().rstrip(".")
            except Exception:
                host = ""
            reg = _registered_domain(host) if host else ""
            seen[key] = {
                "url": u, "label": label, "source": source,
                "registered_domain": reg,
            }

    ingest(malicious_raw, 1, "openphish", MALICIOUS_CAP)
    ingest(benign_raw, 0, "tranco")

    records = list(seen.values())
    print(f"Deduplicated -> {len(records)} unique valid records")
    print(f"Label counts: malicious(1)={sum(r['label'] == 1 for r in records)}  "
          f"benign(0)={sum(r['label'] == 0 for r in records)}")
    print(f"Skipped invalid: {dict(skipped)}")
    print(f"Cross-source conflicts (malicious wins): {len(conflicts)}")

    # --- Split by domain ---
    splits = split_by_domain(records)
    print(f"Split sizes (records): train={len(splits['train'])}  "
          f"val={len(splits['val'])}  test={len(splits['test'])}")
    for name, rows in splits.items():
        m = sum(r["label"] == 1 for r in rows)
        b = sum(r["label"] == 0 for r in rows)
        print(f"  {name}: malicious={m} benign={b}")

    # --- Write outputs ---
    write_csv(os.path.join(OUT_DIR, "malicious_urls.csv"),
              [r for r in records if r["label"] == 1])
    write_csv(os.path.join(OUT_DIR, "benign_urls.csv"),
              [r for r in records if r["label"] == 0])
    for name in ("train", "val", "test"):
        write_csv(os.path.join(OUT_DIR, f"url_{name}.csv"), splits[name])

    # --- Report file ---
    lines = []
    lines.append("SafeGuard web URL dataset curation report (Step 2)")
    lines.append(f"Seed: {SEED}  Ratios: {RATIOS}  BENIGN_CAP: {BENIGN_CAP}")
    lines.append(f"Parsed: malicious(OpenPhish)={len(malicious_raw)} benign(Tranco)={len(benign_raw)}")
    lines.append(f"Unique valid records: {len(records)}")
    lines.append(f"Label counts: malicious(1)={sum(r['label'] == 1 for r in records)} "
                 f"benign(0)={sum(r['label'] == 0 for r in records)}")
    lines.append(f"Skipped invalid reasons: {dict(skipped)}")
    lines.append(f"Cross-source conflicts resolved to malicious: {len(conflicts)}")
    lines.append("")
    lines.append("Split by registered domain (no leakage):")
    for name, rows in splits.items():
        lines.append(f"  {name}: total={len(rows)} malicious={sum(r['label'] == 1 for r in rows)} "
                     f"benign={sum(r['label'] == 0 for r in rows)}")
    lines.append("")
    lines.append("Note: Tranco entries are real domains from a free ranking; the canonical")
    lines.append("root URL https://<domain>/ is formed. URLs are never opened/fetched.")
    with open(os.path.join(OUT_DIR, "curation_report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print("Wrote: datasets/url/malicious_urls.csv, benign_urls.csv, "
          "url_train/val/test.csv, curation_report.txt")
    print("=" * 70)


if __name__ == "__main__":
    main()