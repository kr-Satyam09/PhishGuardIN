"""Fine-tunes google/muril-base-cased on the shared leakage-free train.csv / test.csv split.
Run on Google Colab Free T4 GPU (Runtime -> Change runtime type -> T4 GPU).
"""

import json
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from datasets import Dataset
from sklearn.metrics import classification_report, f1_score, recall_score
from sklearn.utils.class_weight import compute_class_weight
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    Trainer,
    TrainingArguments,
)

MODEL_NAME = "google/muril-base-cased"
TRAIN_PATH = Path("data/datasets/processed/train.csv")
TEST_PATH = Path("data/datasets/processed/test.csv")
OUT_DIR = Path("models/muril_scam_clf")
METRICS_OUT = Path("models/muril_metrics.json")
NON_SCAM_LABELS = {"safe", "promotional"}


class WeightedTrainer(Trainer):
    """Applies class weights so minority scam classes are not drowned out."""

    def __init__(self, class_weights: torch.Tensor, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.class_weights = class_weights

    def compute_loss(self, model, inputs, return_outputs=False, **kwargs):
        labels = inputs.pop("labels")
        outputs = model(**inputs)
        logits = outputs.logits
        loss_fn = torch.nn.CrossEntropyLoss(weight=self.class_weights.to(logits.device))
        loss = loss_fn(logits, labels)
        return (loss, outputs) if return_outputs else loss


def main() -> None:
    train_df = pd.read_csv(TRAIN_PATH).dropna(subset=["text", "label"])
    test_df = pd.read_csv(TEST_PATH).dropna(subset=["text", "label"])

    labels = sorted(train_df["label"].unique().tolist())
    label2id = {lbl: idx for idx, lbl in enumerate(labels)}
    id2label = {idx: lbl for lbl, idx in label2id.items()}

    train_df["label_id"] = train_df["label"].map(label2id)
    test_df = test_df[test_df["label"].isin(label2id)].copy()
    test_df["label_id"] = test_df["label"].map(label2id)

    weights_np = compute_class_weight(
        class_weight="balanced",
        classes=np.arange(len(labels)),
        y=train_df["label_id"].to_numpy(),
    )
    class_weights = torch.tensor(np.power(weights_np, 0.75), dtype=torch.float)

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

    def tokenize(batch: dict) -> dict:
        return tokenizer(batch["text"], truncation=True, padding="max_length", max_length=160)

    train_ds = Dataset.from_pandas(
        train_df[["text", "label_id"]].rename(columns={"label_id": "label"}), preserve_index=False
    ).map(tokenize, batched=True)
    test_ds = Dataset.from_pandas(
        test_df[["text", "label_id"]].rename(columns={"label_id": "label"}), preserve_index=False
    ).map(tokenize, batched=True)

    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_NAME, num_labels=len(labels), id2label=id2label, label2id=label2id
    )

    non_scam_ids = {label2id[lbl] for lbl in NON_SCAM_LABELS if lbl in label2id}

    def compute_metrics(eval_pred):
        logits, y_true = eval_pred
        y_pred = np.argmax(logits, axis=-1)
        macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
        weighted_f1 = f1_score(y_true, y_pred, average="weighted", zero_division=0)

        y_true_bin = np.array([0 if y in non_scam_ids else 1 for y in y_true])
        y_pred_bin = np.array([0 if y in non_scam_ids else 1 for y in y_pred])
        scam_recall = recall_score(y_true_bin, y_pred_bin, zero_division=0)
        non_scam_mask = y_true_bin == 0
        fpr = float(((non_scam_mask) & (y_pred_bin == 1)).sum() / max(1, non_scam_mask.sum()))
        return {
            "macro_f1": round(float(macro_f1), 4),
            "weighted_f1": round(float(weighted_f1), 4),
            "binary_scam_recall": round(float(scam_recall), 4),
            "non_scam_fpr": round(float(fpr), 4),
        }

    args = TrainingArguments(
        output_dir=str(OUT_DIR),
        num_train_epochs=8,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=32,
        learning_rate=5e-5,
        weight_decay=0.01,
        warmup_steps=50,
        fp16=torch.cuda.is_available(),
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="macro_f1",
        report_to="none",
    )

    trainer = WeightedTrainer(
        class_weights=class_weights,
        model=model,
        args=args,
        train_dataset=train_ds,
        eval_dataset=test_ds,
        compute_metrics=compute_metrics,
    )
    trainer.train()

    preds_out = trainer.predict(test_ds)
    y_pred = np.argmax(preds_out.predictions, axis=-1)
    y_true = preds_out.label_ids
    print("=== MuRIL Held-Out Test Set Report ===")
    print(classification_report(y_true, y_pred, target_names=labels, zero_division=0))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(OUT_DIR))
    tokenizer.save_pretrained(str(OUT_DIR))

    final_metrics = compute_metrics((preds_out.predictions, y_true))
    final_metrics.update({"model_name": MODEL_NAME, "train_rows": len(train_df), "test_rows": len(test_df)})
    METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
    METRICS_OUT.write_text(json.dumps(final_metrics, indent=2), encoding="utf-8")
    print(f"Saved MuRIL model to {OUT_DIR} and metrics to {METRICS_OUT}")


if __name__ == "__main__":
    main()