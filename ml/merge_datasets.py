from pathlib import Path
import pandas as pd

RAW_DIR = Path("data/datasets/raw")
PROCESSED_CSV = Path("data/datasets/processed/scam_dataset.csv")
NEW_SAMPLES_CSV = Path("ml/new_samples.csv")

# 1. Load existing starter dataset & check its existing labels
if PROCESSED_CSV.exists():
    starter_df = pd.read_csv(PROCESSED_CSV)
    print("Starter labels:", starter_df["label"].unique().tolist())
else:
    starter_df = pd.DataFrame(columns=["text", "label"])


def classify_scam_label(text: str) -> str:
    t = text.lower()
    if any(k in t for k in ["tourist visa", "visit visa", "original passport", "cambodia", "myanmar", "laos", "thailand"]):
        return "job_trafficking_scam"
    if any(k in t for k in ["personal loan", "instant loan", "emi tenure", "cibil", "loan sanctioned", "loan approved"]):
        return "loan_scam"
    if any(k in t for k in ["electricity", "power", "bill", "disconnect", "gas", "water", "meter"]):
        return "utility_threat"
    if any(k in t for k in ["kyc", "pan", "aadhaar", "account", "bank", "sbi", "hdfc", "icici", "blocked", "suspended", "apk"]):
        return "bank_kyc"
    if any(k in t for k in ["won", "winner", "prize", "lottery", "reward", "cashback", "congratulations", "lakh", "crore"]):
        return "upi_lottery"
    if any(k in t for k in ["job", "work from home", "part time", "earn", "salary", "hiring"]):
        return "job_scam"
    return "general_scam"


records: list[dict[str, str]] = []

# 2. Read Ham SMSes and Spam SMSes folders (.txt files)
for folder_name, is_spam in [("Ham SMSes", False), ("Spam SMSes", True)]:
    folder = RAW_DIR / folder_name
    if folder.exists():
        for txt_file in folder.glob("*.txt"):
            try:
                msg = txt_file.read_text(encoding="utf-8").strip()
            except UnicodeDecodeError:
                msg = txt_file.read_text(encoding="latin-1").strip()
            msg = " ".join(msg.split())
            if msg:
                records.append({
                    "text": msg,
                    "label": classify_scam_label(msg) if is_spam else "safe",
                })

# 3. Read spam_ham_india.csv
india_csv = RAW_DIR / "spam_ham_india.csv"
if india_csv.exists():
    df_csv = pd.read_csv(india_csv, encoding="latin-1")
    cols_lower = {c.lower(): c for c in df_csv.columns}
    label_col = cols_lower.get("label", df_csv.columns[-1])
    text_col = cols_lower.get("msg", cols_lower.get("text", df_csv.columns[0]))

    for _, row in df_csv.iterrows():
        raw_label = str(row[label_col]).strip().lower()
        msg = " ".join(str(row[text_col]).split())
        if not msg or msg == "nan":
            continue
        is_spam = raw_label in ["spam", "1", "scam"]
        records.append({
            "text": msg,
            "label": classify_scam_label(msg) if is_spam else "safe",
        })

# 4. Read curated Step 7C expansion samples (ml/new_samples.csv)
if NEW_SAMPLES_CSV.exists():
    df_new = pd.read_csv(NEW_SAMPLES_CSV, skip_blank_lines=True).dropna(subset=["text"])
    target_col = "category" if "category" in df_new.columns else "label"
    added_count = 0
    for _, row in df_new.iterrows():
        msg = " ".join(str(row["text"]).split())
        lbl = str(row[target_col]).strip().lower()
        if msg and msg != "nan" and lbl and lbl != "nan":
            records.append({"text": msg, "label": lbl})
            added_count += 1
    print(f"Loaded {added_count} curated samples from {NEW_SAMPLES_CSV}")

new_df = pd.DataFrame(records)
combined = pd.concat([starter_df[["text", "label"]], new_df], ignore_index=True)
combined = combined.drop_duplicates(subset=["text"], keep="last")
PROCESSED_CSV.parent.mkdir(parents=True, exist_ok=True)
combined.to_csv(PROCESSED_CSV, index=False, encoding="utf-8")

print(f"Merged dataset saved! Total unique rows: {len(combined)}")
print(combined["label"].value_counts())