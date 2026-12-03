"""Prints a Markdown comparison table from baseline_metrics.json and muril_metrics.json."""

import json
from pathlib import Path

BASELINE_PATH = Path("models/baseline_metrics.json")
MURIL_PATH = Path("models/muril_metrics.json")


def _load(path: Path) -> dict | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> None:
    rows = [r for r in (_load(BASELINE_PATH), _load(MURIL_PATH)) if r is not None]
    if not rows:
        raise FileNotFoundError("No metrics JSON files found in models/.")

    print("| Model | Train / Test Rows | Macro-F1 | Weighted-F1 | Binary Scam Recall | Non-Scam FPR |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: |")
    for m in rows:
        print(
            f"| `{m['model_name']}` | {m['train_rows']} / {m['test_rows']} "
            f"| {m['macro_f1']:.4f} | {m['weighted_f1']:.4f} "
            f"| {m['binary_scam_recall']:.4f} | {m['non_scam_fpr']:.4f} |"
        )


if __name__ == "__main__":
    main()