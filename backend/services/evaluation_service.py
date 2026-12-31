"""
Model evaluation service for SafeGuard web (Scam + Cyberbullying).

This module EVALUATES the already-trained, saved models. It does NOT retrain or
modify any model. It reproduces the exact deterministic stratified train/test
split used during training (test_size=0.25, random_state=42, stratify=y) from
the original labelled datasets, then scores the SAVED models on that held-out
test split with the SAVED vectorizers.

No data leakage: the test rows are never used to fit anything (the models were
fit on the train split during training; we only predict here). If the datasets
or saved models are unavailable, callers get an explicit "unavailable" result
with a reason -- metrics are never fabricated or hardcoded.

Results are cached to backend/ml_models/evaluation_results.json so the frontend
can serve them reproducibly and quickly. Use force_recompute=True to recompute.

Evaluation is deterministic given the same datasets/sklearn version and the
fixed split parameters, so results are reproducible.
"""
import os
import json
import datetime
import platform

import pandas as pd

import joblib

from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                            f1_score, confusion_matrix, classification_report)

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE, "ml_models")
DATASETS_DIR = os.path.join(BASE, "..", "datasets")
RESULTS_PATH = os.path.join(MODEL_DIR, "evaluation_results.json")

# Must match training/train_models.py exactly to reproduce the held-out split.
TEST_SIZE = 0.25
RANDOM_STATE = 42
STRATIFY = True

# name -> (dataset csv, display name, positive label meaning)
MODELS = {
    "scam": {
        "csv": "scam_dataset.csv",
        "display": "Scam Detection",
        "positive": "scam (label 1)",
        "negative": "legitimate (label 0)",
    },
    "cyberbullying": {
        "csv": "cyberbullying_dataset.csv",
        "display": "Cyberbullying Detection",
        "positive": "cyberbullying (label 1)",
        "negative": "not cyberbullying (label 0)",
    },
}


def _version_info():
    try:
        import sklearn
        return {"scikit-learn": sklearn.__version__, "python": platform.python_version()}
    except Exception:
        return {}


def _load_model_pair(name):
    model_path = os.path.join(MODEL_DIR, f"{name}_model.joblib")
    vec_path = os.path.join(MODEL_DIR, f"{name}_vectorizer.joblib")
    if not (os.path.exists(model_path) and os.path.exists(vec_path)):
        return None, None
    return joblib.load(model_path), joblib.load(vec_path)


def _evaluate_one(name, cfg):
    """Evaluate one saved model on the reproduced held-out test split.

    Returns a result dict. Raises ValueError with a clear reason if inputs are
    missing/unusable (caller converts to an unavailable result).
    """
    csv_path = os.path.join(DATASETS_DIR, cfg["csv"])
    if not os.path.exists(csv_path):
        raise ValueError(f"dataset not found: {cfg['csv']}")

    df = pd.read_csv(csv_path)
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError(f"{cfg['csv']} must contain 'text' and 'label' columns")
    df = df.dropna(subset=["text", "label"])
    if df.empty:
        raise ValueError(f"{cfg['csv']} has no usable rows")

    X = df["text"].astype(str)
    y = df["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE,
        stratify=y if STRATIFY else None)

    model, vectorizer = _load_model_pair(name)
    if model is None or vectorizer is None:
        raise ValueError(f"saved model/vectorizer for '{name}' not found in ml_models")

    # Score the SAVED model on the held-out test split (no fitting here).
    X_test_vec = vectorizer.transform(X_test)
    y_pred = model.predict(X_test_vec)

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    report = classification_report(y_test, y_pred, labels=[0, 1],
                                  target_names=["legitimate (0)", "positive (1)"],
                                  zero_division=0, output_dict=True)

    def _m(val):
        val = val or {}
        return {
            "precision": round(float(val.get("precision", 0.0)), 4),
            "recall": round(float(val.get("recall", 0.0)), 4),
            "f1-score": round(float(val.get("f1-score", 0.0)), 4),
            "support": int(val.get("support", 0)),
        }

    positive_report = report.get("positive (1)", {})
    macro_report = report.get("macro avg", {})
    weighted_report = report.get("weighted avg", {})

    return {
        "model": name,
        "model_name": cfg["display"],
        "metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": _m(positive_report),
            "recall": _m(positive_report),
            "f1_score": _m(positive_report),
            "macro": _m(macro_report),
            "weighted": _m(weighted_report),
        },
        "confusion_matrix": {
            "labels": ["legitimate (0)", "positive (1)"],
            "matrix": cm.tolist(),  # [[TN, FP], [FN, TP]]
            "tn": int(cm[0][0]), "fp": int(cm[0][1]),
            "fn": int(cm[1][0]), "tp": int(cm[1][1]),
        },
        "classification_report": report,
        "dataset": {
            "file": cfg["csv"],
            "size": int(len(df)),
            "class_distribution": {str(int(k)): int(v) for k, v in y.value_counts().sort_index().items()},
            "positive_meaning": cfg["positive"],
            "negative_meaning": cfg["negative"],
        },
        "test_set": {
            "size": int(len(X_test)),
            "class_distribution": {str(int(k)): int(v) for k, v in y_test.value_counts().sort_index().items()},
            "split": {
                "test_size": TEST_SIZE,
                "random_state": RANDOM_STATE,
                "stratify": STRATIFY,
                "method": "deterministic stratified train/test split (reproduced from training)",
            },
        },
        "train_size": int(len(X_train)),
        "evaluation_date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "library_versions": _version_info(),
    }


def _unavailable(reason, model=None):
    return {
        "available": False,
        "reason": reason,
        "models": [],
        "evaluation_date": None,
    }


def compute_evaluation(force=False):
    """Compute (or load cached) evaluation results for both models.

    Returns a dict:
      {
        "available": bool,
        "generated_at": iso,
        "evaluation_date": iso (latest model eval) or None,
        "methodology": {...},
        "models": [ {model result...}, ... ],
        "errors": [ {model, reason}, ... ],
      }
    If a model's data/model is missing it is listed under "errors" and the
    overall "available" reflects whether any model was evaluated.
    """
    # Load cache if present and not forced
    if not force and os.path.exists(RESULTS_PATH):
        try:
            with open(RESULTS_PATH, "r", encoding="utf-8") as f:
                cached = json.load(f)
            if cached.get("available") and cached.get("models"):
                cached.setdefault("methodology", _methodology())
                return cached
        except Exception:
            pass  # fall through and recompute

    models = []
    errors = []
    for name, cfg in MODELS.items():
        try:
            res = _evaluate_one(name, cfg)
            models.append(res)
        except Exception as e:
            errors.append({"model": name, "model_name": cfg["display"], "reason": str(e)})

    available = len(models) > 0
    result = {
        "available": available,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "evaluation_date": max((m["evaluation_date"] for m in models), default=None),
        "methodology": _methodology(),
        "models": models,
        "errors": errors,
    }
    if available:
        _persist(result)
    return result


def _methodology():
    return {
        "description": ("Saved models scored on a held-out test split reproduced "
                       "deterministically from the original labelled datasets "
                       "(stratified, test_size=0.25, random_state=42). No retraining; "
                       "no data leakage (test rows never used to fit)."),
        "test_size": TEST_SIZE,
        "random_state": RANDOM_STATE,
        "stratify": STRATIFY,
        "retrained": False,
        "models_fitted_on": "train split only (during original training)",
        "scored_on": "held-out test split with saved vectorizer + saved model",
    }


def _persist(result):
    try:
        os.makedirs(MODEL_DIR, exist_ok=True)
        with open(RESULTS_PATH, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
    except Exception:
        pass  # caching is best-effort; the in-memory result is still valid


def get_evaluation(force=False):
    """Public entry: returns the evaluation dict (cached or recomputed).

    Never fabricates metrics. If nothing can be evaluated, returns
    {"available": False, "reason": ..., "models": [], "errors": [...]}.
    """
    result = compute_evaluation(force=force)
    if not result.get("available"):
        reasons = []
        for e in result.get("errors", []):
            reasons.append(f"{e.get('model_name' or e.get('model'))}: {e.get('reason')}")
        reason = ("Evaluation data/models unavailable. " + " | ".join(reasons)
                  if reasons else "Evaluation data/models unavailable.")
        result["reason"] = reason
    return result
