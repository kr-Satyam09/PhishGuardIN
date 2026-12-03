import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, recall_score
from sklearn.pipeline import Pipeline

TRAIN_PATH = Path("data/datasets/processed/train.csv")
TEST_PATH = Path("data/datasets/processed/test.csv")
MODEL_OUT = Path("models/baseline_clf.joblib")
METRICS_OUT = Path("models/baseline_metrics.json")
NON_SCAM_LABELS = {"safe", "promotional"}


def main() -> None:
    if not TRAIN_PATH.exists() or not TEST_PATH.exists():
        raise FileNotFoundError(
            "train.csv / test.csv not found. Run `python ml/augment_and_prepare.py` first."
        )

    train_df = pd.read_csv(TRAIN_PATH).dropna(subset=["text", "label"])
    test_df = pd.read_csv(TEST_PATH).dropna(subset=["text", "label"])

    clf = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=25000,
                    sublinear_tf=True,
                ),
            ),
            ("logreg", LogisticRegression(max_iter=1500, class_weight="balanced", C=2.0)),
        ]
    )
    clf.fit(train_df["text"], train_df["label"])

    y_true = test_df["label"]
    y_pred = pd.Series(clf.predict(test_df["text"]), index=test_df.index)

    print("=== Held-Out Test Set: Multiclass Classification Report ===")
    print(classification_report(y_true, y_pred, zero_division=0))

    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    y_true_bin = (~y_true.isin(NON_SCAM_LABELS)).astype(int)
    y_pred_bin = (~y_pred.isin(NON_SCAM_LABELS)).astype(int)

    scam_recall = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    non_scam_mask = y_true_bin == 0
    fpr = float(((non_scam_mask) & (y_pred_bin == 1)).sum() / max(1, non_scam_mask.sum()))

    print(f"Macro-F1 (all classes):       {macro_f1:.4f}")
    print(f"Weighted-F1:                  {weighted_f1:.4f}")
    print(f"Binary Scam Recall:           {scam_recall:.4f}")
    print(f"Safe/Promo False Positive:    {fpr:.4f}")

    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": clf, "model_name": "tfidf_char_logreg_v2"}, MODEL_OUT)

    metrics = {
        "model_name": "tfidf_char_logreg_v2",
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "binary_scam_recall": round(scam_recall, 4),
        "non_scam_fpr": round(fpr, 4),
    }
    METRICS_OUT.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"Saved model to {MODEL_OUT} and metrics to {METRICS_OUT}")


if __name__ == "__main__":
    main()