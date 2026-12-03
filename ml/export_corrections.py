"""Exports user-flagged corrections (👎) from scam_explainer.db into a review CSV for retraining."""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from scam_explainer.config import settings
from scam_explainer.pipeline.analytics import fetch_correction_rows

DEFAULT_OUT = Path("data/datasets/processed/corrections_review.csv")


def main() -> None:
    db_path = Path(getattr(settings, "database_path", "scam_explainer.db"))
    if not db_path.exists():
        fallback = Path("scam_explainer.db")
        if fallback.exists():
            db_path = fallback
        else:
            print(f"Database not found at {db_path}. Run the bot and log some scans first.")
            return

    rows = fetch_correction_rows(db_path)
    if not rows:
        print("No user corrections (👎) found in scan_logs yet.")
        return

    DEFAULT_OUT.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys())
    with DEFAULT_OUT.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Exported {len(rows)} correction row(s) from {db_path} -> {DEFAULT_OUT}")
    print("Review `suggested_label` in the CSV before merging verified rows into training data.")


if __name__ == "__main__":
    main()