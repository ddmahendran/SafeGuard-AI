"""
Step 3: Evaluate existing URL detection rules on the curated held-out test set.

Runs inspect_url() on every URL in datasets/url/url_test.csv using the rule-based
engine with an INJECTED EMPTY threat-intel feed (phish_feed=set()). This keeps the
evaluation offline-safe, deterministic, and reproducible (no live feed download,
no submitted URLs opened/visited/fetched).

Binary framing for metrics:
  - Positive (suspicious): classification in {Critical risk, High risk, Medium risk}
  - Negative (benign): Low risk / Unverified / Local Development Address

Reports: confusion matrix, accuracy, precision, recall, F1-score, plus per-class
breakdown and false-positive / false-negative examples.
"""
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from backend.services.url_service import inspect_url, reset_feed_cache

SUSPICIOUS = {"Critical risk", "High risk", "Medium risk"}

BASE = "datasets/url"


def load_test(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append(r)
    return rows


def classify_bin(cls):
    return 1 if cls in SUSPICIOUS else 0


def main():
    reset_feed_cache()
    test_path = os.path.join(BASE, "url_test.csv")
    rows = load_test(test_path)
    print(f"Evaluating {len(rows)} test URLs (rule-based, injected empty feed)")

    tp = tn = fp = fn = 0
    fp_examples = []
    fn_examples = []
    cls_counts = {}  # classification -> {true0: n, true1: n}

    for r in rows:
        true_label = int(r["label"])
        res = inspect_url(r["url"], phish_feed=set())
        pred = classify_bin(res["classification"])
        cls = res["classification"]
        b = cls_counts.setdefault(cls, {0: 0, 1: 0})
        b[true_label] += 1

        if true_label == 1 and pred == 1:
            tp += 1
        elif true_label == 0 and pred == 0:
            tn += 1
        elif true_label == 0 and pred == 1:
            fp += 1
            fp_examples.append((r["url"], cls, res["score"], res["indicators"][:1]))
        else:
            fn += 1
            fn_examples.append((r["url"], cls, res["score"], res["indicators"][:1]))

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    print("=" * 60)
    print("URL rule-based evaluation (test split)")
    print("=" * 60)
    print(f"Test records: total={total}  malicious(1)={sum(int(r['label']) for r in rows)} "
          f"benign(0)={sum(1-int(r['label']) for r in rows)}")
    print()
    print("Confusion matrix (rows=true label, cols=pred label):")
    print(f"                 pred=0(benign)  pred=1(suspicious)")
    print(f"  true=0(benign)     {tn:4d}              {fp:4d}")
    print(f"  true=1(malicious)  {fn:4d}              {tp:4d}")
    print()
    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}  ({tp}/{tp+fp})")
    print(f"Recall   : {recall:.4f}  ({tp}/{tp+fn})")
    print(f"F1-score : {f1:.4f}")
    print()
    print("Per-classification breakdown (counts true0/true1):")
    for cls in sorted(cls_counts):
        print(f"  {cls:<28} benign={cls_counts[cls][0]:4d}  malicious={cls_counts[cls][1]:4d}")
    print()
    print(f"False positives (benign flagged suspicious): {fp}")
    for url, cls, score, ind in fp_examples[:8]:
        print(f"  [{cls} score={score}] {url}  :: {ind}")
    print()
    print(f"False negatives (malicious missed): {fn}")
    for url, cls, score, ind in fn_examples[:8]:
        print(f"  [{cls} score={score}] {url}  :: {ind}")

    report_path = os.path.join(BASE, "evaluation_report.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("URL rule-based evaluation (test split)\n")
        f.write(f"Records: total={total} malicious={sum(int(r['label']) for r in rows)} "
                f"benign={sum(1-int(r['label']) for r in rows)}\n")
        f.write(f"Confusion (TN={tn} FP={fp} FN={fn} TP={tp})\n")
        f.write(f"Accuracy={accuracy:.4f} Precision={precision:.4f} "
                f"Recall={recall:.4f} F1={f1:.4f}\n")
    print(f"\nWrote {report_path}")


if __name__ == "__main__":
    main()