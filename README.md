# Multilingual Scam Explainer (Suraksha Bot)

A hybrid 6-stage NLP & OCR Telegram bot that inspects forwarded SMS, WhatsApp texts, and screenshots, redacts sensitive Indian PII, detects common scam patterns, and replies with a calm Hindi voice note explaining **why** a message is risky and **what to do next**.

## Quick Start

1. **Install prerequisites:** Python 3.11/3.12 and `ffmpeg` (required for Telegram `.ogg` Opus voice notes).
2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   ```
3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
4. **Configure your bot token:**
   - Copy `.env.example` to `.env`
   - Paste your token from Telegram `@BotFather` into `TELEGRAM_BOT_TOKEN`
5. **Seed dataset, train baseline, run tests, and start bot:**
   ```bash
   python ml/seed_dataset.py
   python ml/train_baseline.py
   pytest -v
   PYTHONPATH=src python -m scam_explainer.bot.telegram_app
   ```
   *(On Windows PowerShell, set `$env:PYTHONPATH="src"` before running `python -m scam_explainer.bot.telegram_app`.)*

## Important Note on Training Data
`ml/seed_dataset.py` contains 32 synthetic starter examples so you can test the entire pipeline right away. To build a production-grade model, expand `data/datasets/processed/scam_dataset.csv` with public Indian Hinglish/SMS scam datasets and real anonymized forwards, then re-run `ml/train_baseline.py` or fine-tune `google/muril-base-cased` using `ml/train_muril.py` on Google Colab.
