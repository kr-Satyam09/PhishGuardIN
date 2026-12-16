# 🛡️ PhishGuardIN (`@PhishGuardINBot`)

[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/kr-Satyam09/PhishGuardIN/releases/tag/v1.0.0)
[![Live Bot](https://img.shields.io/badge/Telegram-@PhishGuardINBot-26A5E4?logo=telegram)](https://t.me/PhishGuardINBot)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Database](https://img.shields.io/badge/PostgreSQL-Neon-00E599?logo=postgresql&logoColor=black)](https://neon.tech/)
[![License](https://img.shields.io/badge/License-Source--Available%20(No%20Derivatives)-orange.svg)](LICENSE)

**PhishGuardIN** is a free, source-available, privacy-first multimodal AI scam and cyber-safety checker built specifically for India. Users can forward suspicious SMS/WhatsApp messages, links, screenshots, UPI QR codes, voice notes, or phone numbers to **`@PhishGuardINBot`** on Telegram and receive a calm, plain-language risk verdict—plus a native audio voice note—in **8 Indian languages** before clicking a link, scanning a QR code, or sending money.

👉 **Try it live on Telegram:** [@PhishGuardINBot](https://t.me/PhishGuardINBot)

---

## 📸 Live Demo

| High-Risk Scam Detection | Overseas Job / Hindi Guardrail | Low False-Positive Verification | Caller Intelligence (`/checknumber`) |
| :---: | :---: | :---: | :---: |
| ![High Risk Detection](docs/screenshots/01_high_risk_scam.png) | ![Job Trafficking & Hindi](docs/screenshots/02_job_trafficking_or_qr.png) | ![Safe Check](docs/screenshots/03_safe_official.png) | ![Phone Number Check](docs/screenshots/04_checknumber.png) |

---

## ✨ Key Capabilities

* **Multimodal Input Scanning:** Analyzes raw SMS/WhatsApp texts, space-broken or shortened URLs (`bit.ly`, `hu3.in`, `ct3.io`), screenshots, UPI QR codes (OpenCV decoding + Gemini Vision OCR), and call recordings/voice notes (Gemini ASR).
* **India-Specific Threat Coverage:** Detects Digital Arrest threats (fake CBI/TRAI/FedEx/Skype intimidation), UPI PIN & "scan QR to receive money" traps, fake Bank/PAN KYC suspension alerts, e-Challan/Parivahan phishing portals on free hosts (`vercel.app`), unsolicited instant loan lures, fake corporate job deposits & Telegram/YouTube task scams, and overseas job-trafficking lures (Southeast Asia tourist-visa / passport-confiscation scams).
* **Strict Safety Guardrails & Official Routing:** Overseas recruitment offers never receive a casual "safe" stamp and automatically route users to official Indian portals—**eMigrate (`emigrate.gov.in`)**, **MEA PBSK (`1800-11-3090`)**, **Child Helpline (`1098`)**, **Women Helpline (`181`)**, **Sanchar Saathi Chakshu (`sancharsaathi.gov.in/sfc`)**, and **National Cyber Helpline (`1930` / `cybercrime.gov.in`)**.
* **8 Indian Languages + Voice Notes:** Explains verdicts in native script (never Romanized Hinglish) with `edge-tts` voice notes for **Indian English, Hindi, Marathi, Bengali, Tamil, Telugu, Gujarati, and Kannada**—designed for parents and non-technical family members.
* **Offline Caller Metadata & Hashed Community Reports (`/checknumber`):** Checks official Indian helplines, high-risk international scam prefixes (`+855`, `+95`, `+856`, etc.), TRAI `140` (telemarketing) vs `160` (transactional/service) headers, offline telecom carrier/circle metadata (`phonenumbers`), and deduplicated SHA-256 hashed community spam reports.
* **Privacy-by-Design Persistence:** Powered by **Neon PostgreSQL** (with automatic local SQLite fallback). Stores **zero raw user messages, screenshots, audio clips, or plaintext phone numbers**—only anonymized risk metadata, latency metrics, active-learning votes (`👍`/`👎`), and SHA-256 phone hashes.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A["Telegram User (@PhishGuardINBot)<br/>Text / Link / Screenshot / UPI QR / Voice / /checknumber"] --> B["Guardrails & Rate Limiter<br/>Size, Duration & Sliding-Window Limits"]
    B --> C{"Input Type"}
    C -->|Photo / QR| D["OpenCV UPI QR Decoder +<br/>Gemini Vision OCR"]
    C -->|Voice / Audio| E["Gemini Audio Transcription (ASR)"]
    C -->|Text / URL| F["PII Redaction & URL Normalization"]
    D --> F
    E --> F
    F --> G["Deterministic Rule Engine<br/>URL Redirect Expansion, RDAP Domain Age,<br/>Brand Spoofing, QR/PIN & Trafficking Rules"]
    F --> H["Baseline ML Classifier (v3)<br/>Char-Ngram TF-IDF + Logistic Regression"]
    G --> I["Hybrid Risk Fusion & Scoring<br/>Trust Discounts + Critical Escalation Guardrails"]
    H --> I
    I --> J["Plain-Language Explainer<br/>4-Model Gemini Fallback Router + Offline Templates"]
    J --> K["Native Text Reply + edge-tts Voice Note<br/>(Isolated TTS Fallback) + Official Action Buttons"]
    I --> L[("Neon PostgreSQL<br/>Anonymized scan_logs & Hashed phone_reports")]
```

### Engineering Highlights
* **512 MB Cloud Memory Optimization:** Split local ML training dependencies (`requirements-ml.txt`) from production cloud inference (`requirements-cloud.txt`) using `opencv-python-headless` and a lightweight `scikit-learn` character-ngram model so the Docker container runs reliably inside Render's 512 MB RAM tier.
* **Fault-Tolerant AI & TTS:** Uses a unified 4-model Gemini fallback router (`gemini_client.py` with `gemini-3.5-flash-lite` primary) plus deterministic offline templates and isolated `edge-tts` error handling so external API or voice synthesis blips never drop a user's safety verdict.
* **Security Hardening:** Parameterized SQLAlchemy ORM queries, admin-gated `/stats`, automatic `tempfile` cleanup for uploaded media, prompt-injection delimiters (`<untrusted_message>`), and zero raw exception leakage to end users.

---

## 📊 Held-Out ML Model Benchmarks (`tfidf_char_logreg_v3`)

Evaluated on a leakage-free held-out test split (**4,306 unique balanced samples** — `3,444` train / `862` test across 13 multiclass categories, combining Indian SMS corpora, synthetic audited patterns, and curated India-specific scam templates):

| Metric | Held-Out Test Score |
| :--- | :---: |
| **Overall Multiclass Accuracy** | **92.0%** |
| **Weighted F1-Score** | **0.9181** |
| **Macro F1-Score (13 classes)** | **0.7726** |
| **Binary Scam Recall** | **94.83%** |
| **Safe / Promotional False-Positive Rate** | **2.41%** |

> **Why Hybrid (Rules + ML)?** Newer threat classes (`loan_scam`, `job_trafficking_scam`) have fewer raw training samples than older SMS classes, so `DeterministicRuleEngine` provides high-precision safety floors while the ML model catches unseen phrasing variations.

---

## 📁 Repository Structure

```text
PhishGuardIN/
├── data/
│   ├── blocklists/scam_keywords.json      # Brands, allowlists, TLDs, scam & trafficking triggers
│   ├── i18n/explanations_i18n.json        # 8-language badges, topics & offline explanation templates
│   └── datasets/processed/                # Leakage-verified train/test splits
├── docs/screenshots/                      # Demo screenshots
├── ml/
│   ├── merge_datasets.py                  # Merges raw SMS & curated expansion samples
│   ├── augment_and_prepare.py             # Balanced dataset preparation & train/test split
│   ├── train_baseline.py                  # Trains & evaluates models/baseline_clf.joblib (v3)
│   └── new_samples.csv                    # Curated loan, trafficking & hard-negative samples
├── models/
│   ├── baseline_clf.joblib                # Production TF-IDF + Logistic Regression model (v3)
│   └── baseline_metrics.json              # Recorded held-out evaluation metrics
├── src/scam_explainer/
│   ├── bot/telegram_app.py                # Telegram handlers, inline buttons & TTS delivery
│   ├── db/                                # SQLAlchemy models & Neon/SQLite engine setup
│   └── pipeline/                          # Rules, domain age, OCR, ASR, ML, explainer, phone_check
├── tests/                                 # Offline pytest regression suite
├── Dockerfile                             # Lightweight cloud container image
├── LICENSE                                # PhishGuardIN Source-Available No-Derivatives License (v1.0)
├── requirements-cloud.txt                 # Production runtime dependencies (<512 MB RAM)
└── pyproject.toml                         # Package configuration (v1.0.0)
```

---

## 🧪 Architecture & Test Reference

> **License Note:** This repository is published for transparency, security inspection, and educational reading under the [PhishGuardIN Source-Available No-Derivatives License (v1.0)](LICENSE). Hosting, mirroring, modifying, or deploying your own copy of the bot requires prior written permission from the copyright holder.

### Required Environment Variables (Production Runtime)
```env
TELEGRAM_BOT_TOKEN=<botfather_token>
GEMINI_API_KEY=<gemini_api_key>
ADMIN_TELEGRAM_IDS=<numeric_telegram_admin_id>
DATABASE_URL=<neon_postgresql_connection_uri>   # Falls back to local SQLite if unset
```

### Author Build, Test & Retraining Commands
```bash
# Install production runtime dependencies
python -m pip install -r requirements-cloud.txt
python -m pip install -e . --no-deps

# Run offline regression test suite (isolated temp SQLite DB, no network calls)
python -m pytest -v

# Retrain baseline ML classifier (v3)
python ml/merge_datasets.py
python ml/augment_and_prepare.py
python ml/train_baseline.py

# Start production polling + health-check entrypoint
python run.py
```

---

## ⚠️ Honest Limitations

* **Probabilistic Screening, Not Legal Proof:** PhishGuardIN is an early-warning triage assistant; users should always verify high-stakes requests through official apps, bank branches, or government portals (`emigrate.gov.in`, `parivahan.gov.in`, `cybercrime.gov.in`).
* **Small Support on Emerging Classes:** `loan_scam` and `job_trafficking_scam` rely heavily on deterministic rules and safety guardrails until larger real-world labeled datasets are collected via anonymized active-learning feedback.
* **Offline Template Parity:** English and Hindi include full offline fallback templates for every category; the other 6 languages rely on Gemini for newly added threat categories and fall back to English if Gemini is unreachable.
* **Free-Tier Hosting Constraints:** Hosted on Render's free tier (512 MB RAM) with keep-alive monitoring; occasional platform recycles can introduce a ~50-second cold start.

---

## 🗺️ Roadmap (`v2.0.0`)

* **Public Web App (`FastAPI` + `Next.js`):** Expose `ScamPipeline` through a browser interface backed by the existing Neon PostgreSQL database so non-Telegram users can scan messages, offer letters, and QR codes directly.
* **Dataset Expansion (`v4` Classifier):** Grow labeled training samples for `loan_scam`, `job_trafficking_scam`, and regional-language scams using anonymized active-learning feedback.
* **Extended Modules:** Long-form phishing email header/SPF/DKIM inspection and AI-generated scam voice/deepfake detection.

---

## 📜 License & Disclaimer

**PhishGuardIN Source-Available No-Derivatives License (v1.0)**  
Copyright © 2026 Satyam Kumar. All rights reserved. See [`LICENSE`](LICENSE) for the complete legal text.

* **Permitted Use:** You may use the official `@PhishGuardINBot` on Telegram for personal or family scam-safety checks, and view this repository solely for transparency, security inspection, or educational reading.
* **Strict Restrictions:** Without prior written permission from the copyright holder, you may **not** modify, adapt, reverse-engineer, create derivative works from, copy/reuse any part of the code, ML pipelines, prompts, or datasets, host/mirror/deploy your own copy, monetize or use the software commercially, or use `"PhishGuardIN"`, `"@PhishGuardINBot"`, or the author's name to impersonate or endorse another service.
* **Cybersecurity & Warranty Disclaimer:** The software is provided **"AS IS"**, without warranty of any kind. Risk scores, OCR/ASR outputs, and explanations are probabilistic and intended solely for informational safety assistance—they do not constitute legal, financial, or official law-enforcement advice. The author and copyright holder are not liable for any financial loss, claim, or damages arising from use of or reliance on the software.