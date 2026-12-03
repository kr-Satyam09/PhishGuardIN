import sqlite3
from pathlib import Path

from scam_explainer.pipeline.analytics import (
    build_family_share_warning,
    compute_bot_stats,
    fetch_correction_rows,
    format_stats_message,
)


def _create_sample_db(db_path: Path) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT,
                input_type TEXT,
                sanitized_text TEXT,
                risk_level TEXT,
                risk_score REAL,
                category TEXT,
                latency_ms REAL,
                user_helpful INTEGER,
                user_correction TEXT
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO scan_logs (
                created_at, input_type, sanitized_text, risk_level, risk_score,
                category, latency_ms, user_helpful, user_correction
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                ("2026-12-03 10:00:00", "text", "SBI YONO blocked click xyz", "HIGH", 0.95, "bank_kyc", 120.0, 1, None),
                ("2026-12-03 10:05:00", "call_audio", "Mumbai Crime Branch digital arrest", "HIGH", 0.88, "digital_arrest", 450.0, 1, None),
                ("2026-12-03 10:10:00", "screenshot", "Kotak credit card promo", "LOW", 0.20, "safe", 300.0, 1, None),
                ("2026-12-03 10:15:00", "text", "Genuine branch KYC reminder", "MEDIUM", 0.55, "bank_kyc", 200.0, 0, "safe"),
            ],
        )


def test_compute_and_format_bot_stats(tmp_path: Path) -> None:
    db_file = tmp_path / "sample.db"
    _create_sample_db(db_file)

    stats = compute_bot_stats(db_file)
    assert stats.total_scans == 4
    assert stats.high_risk_count == 2
    assert stats.medium_risk_count == 1
    assert stats.low_risk_count == 1
    assert stats.median_latency_ms == 250.0
    assert stats.helpful_rate_pct == 75.0
    assert stats.corrections_count == 1
    assert stats.top_categories[0] == ("bank_kyc", 2)

    formatted = format_stats_message(stats)
    assert "Total Scans: 4" in formatted
    assert "250 ms" in formatted
    assert "75.0% helpful" in formatted
    assert "bank_kyc (2)" in formatted


def test_fetch_correction_rows_returns_disagreements(tmp_path: Path) -> None:
    db_file = tmp_path / "sample.db"
    _create_sample_db(db_file)

    rows = fetch_correction_rows(db_file)
    assert len(rows) == 1
    assert rows[0]["user_correction"] == "safe"
    assert rows[0]["suggested_label"] == "safe"
    assert rows[0]["predicted_category"] == "bank_kyc"

def test_family_share_warning_omits_technical_jargon() -> None:
    hi_alert = build_family_share_warning(
        "यह नकली डिजिटल अरेस्ट धमकी है।",
        "Fake police/CBI digital arrest scam.",
        lang="hi",
    )
    assert "Risk Score" not in hi_alert
    assert "Category:" not in hi_alert
    assert "1930" in hi_alert
    assert "परिवार के लिए साइबर सुरक्षा चेतावनी" in hi_alert

    en_alert = build_family_share_warning(
        "This looks like a fake UPI cashback QR code.",
        "This looks like a fake UPI cashback QR code.",
        lang="en",
    )
    assert "Family Cyber Safety Alert" in en_alert
    assert en_alert.count("fake UPI cashback QR code") == 1