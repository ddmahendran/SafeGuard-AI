import os
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend", "ml_models")
os.makedirs(MODELS, exist_ok=True)

def train(name, csv_path):
    df = pd.read_csv(csv_path)
    X = df["text"].astype(str)
    y = df["label"].astype(int)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    vec = TfidfVectorizer(lowercase=True, stop_words="english", ngram_range=(1,2))
    Xtrv = vec.fit_transform(Xtr)
    Xtev = vec.transform(Xte)
    clf = LinearSVC(class_weight="balanced")
    clf.fit(Xtrv, ytr)
    pred = clf.predict(Xtev)
    print(name, "acc", round(accuracy_score(yte, pred),3), "prec", round(precision_score(yte, pred, zero_division=0),3),
          "recall", round(recall_score(yte, pred, zero_division=0),3), "f1", round(f1_score(yte, pred, zero_division=0),3))
    print("cm", confusion_matrix(yte, pred).tolist())
    joblib.dump(clf, os.path.join(MODELS, f"{name}_model.joblib"))
    joblib.dump(vec, os.path.join(MODELS, f"{name}_vectorizer.joblib"))

train("scam", os.path.join(BASE, "datasets", "scam_dataset.csv"))
train("cyberbullying", os.path.join(BASE, "datasets", "cyberbullying_dataset.csv"))
print("done")
