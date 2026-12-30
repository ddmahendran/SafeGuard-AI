import os
import joblib

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE, "ml_models")

def load(name):
    model = joblib.load(os.path.join(MODEL_DIR, f"{name}_model.joblib"))
    vec = joblib.load(os.path.join(MODEL_DIR, f"{name}_vectorizer.joblib"))
    return model, vec

MODELS = {}
for n in ("scam", "cyberbullying"):
    try:
        MODELS[n] = load(n)
    except Exception:
        MODELS[n] = None

def predict(name, text):
    m, v = MODELS[name]
    text = (text or "").strip()
    if not text:
        return 0
    # Guard against extremely short fragments that produce no usable features
    if len(text) < 3 or not any(c.isalpha() for c in text):
        return 0
    X = v.transform([text])
    # Safeguard: if the TF-IDF vector has no features, do not rely on the
    # LinearSVC intercept (which can default to cyberbullying=1 for unknown text).
    if X.nnz == 0:
        return 0
    pred = int(m.predict(X)[0])
    # For cyberbullying, additionally require a positive decision margin
    if name == "cyberbullying":
        try:
            margin = float(m.decision_function(X)[0])
        except Exception:
            margin = 0.0
        if margin <= 0:
            return 0
    return pred
