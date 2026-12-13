import asyncio
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from scam_explainer.config import settings
from scam_explainer.db.database import Base
from scam_explainer.pipeline import phone_check
from scam_explainer.pipeline.analytics import compute_bot_stats, format_stats_message
from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ClassifierResult, RiskLevel, ScamCategory


@pytest.fixture()
def offline_explainer(monkeypatch: pytest.MonkeyPatch) -> PlainLanguageExplainer:
    monkeypatch.setattr(settings, "gemini_api_key", "")
    return PlainLanguageExplainer()


@pytest.fixture()
def isolated_phone_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_phones.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    TestSession = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    Base.metadata.create_all(bind=test_engine)
    monkeypatch.setattr(phone_check, "init_db", lambda: None)
    monkeypatch.setattr(phone_check, "SessionLocal", TestSession)
    return TestSession


def test_unsolicited_loan_sms_flagged(offline_explainer: PlainLanguageExplainer) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Dear Customer, Rs.5,000 to Rs.2,00,000* Personal Loan available. "
        "Choose your EMI tenure. Apply now http://hu3.in/LOANAM/eUdiNW - AdCounty"
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "shortened_url" in rule_res.flags
    assert "insecure_http_url" in rule_res.flags
    assert "unsolicited_loan_lure" in rule_res.flags
    assert rule_res.suspected_category == ScamCategory.LOAN_SCAM

    ml_stub = ClassifierResult(
        scam_probability=0.30, predicted_category=ScamCategory.SAFE, model_name="test"
    )
    risk_level, score, category, explanation, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level in {RiskLevel.MEDIUM, RiskLevel.HIGH}
    assert score >= 0.45
    assert category == ScamCategory.LOAN_SCAM
    assert "loan" in explanation.lower()


def test_overseas_job_trafficking_high_risk_and_routing(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Urgent hiring for data entry job in Thailand! Free flight and stay, "
        "travel on tourist visa and submit original passport today."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "overseas_job_trafficking_risk" in rule_res.flags
    assert rule_res.suspected_category == ScamCategory.JOB_TRAFFICKING_SCAM

    ml_stub = ClassifierResult(
        scam_probability=0.15, predicted_category=ScamCategory.SAFE, model_name="test"
    )
    risk_level, score, category, explanation, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.JOB_TRAFFICKING_SCAM
    assert "emigrate.gov.in" in explanation
    assert "1800-11-3090" in explanation


def test_overseas_job_guardrail_never_low_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = "Customer support vacancy in Bangkok with attractive monthly salary."
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "overseas_job_unverified" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.05, predicted_category=ScamCategory.SAFE, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level != RiskLevel.LOW
    assert score >= 0.52
    assert category == ScamCategory.JOB_TRAFFICKING_SCAM


def test_allowlisted_retail_promo_stays_safe(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Discover the Latest @ Bata! Enjoy 200 Bonus Points on Rs 1500 bill "
        "at bata.in till 08 Dec. TnC apply."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "official_domain_only" in rule_res.trust_signals

    ml_stub = ClassifierResult(
        scam_probability=0.20, predicted_category=ScamCategory.PROMOTIONAL, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.LOW
    assert score <= 0.28
    assert category == ScamCategory.PROMOTIONAL


def test_phone_check_helplines_prefixes_and_community_reports(isolated_phone_db) -> None:
    # Official helplines
    h_child = phone_check.check_phone_number("1098")
    assert "OFFICIAL HELPLINE" in h_child.risk_badge
    assert h_child.can_report is False

    # High-risk international prefix
    intl = phone_check.check_phone_number("+85512345678")
    assert "HIGH RISK" in intl.risk_badge

    # TRAI 160 vs 140
    assert "160" in phone_check.check_phone_number("1600123456").risk_badge
    assert "140" in phone_check.check_phone_number("1409123456").risk_badge

    # Indian mobile metadata + deduplicated hashed community reporting
    num = "+919876543210"
    initial = phone_check.check_phone_number(num)
    assert initial.region_info == "India"
    assert initial.community_reports == 0
    assert initial.can_report is True

    counted_1, total_1 = phone_check.record_phone_report(num, telegram_user_id=101)
    assert counted_1 is True and total_1 == 1

    # Duplicate report from same user should not increment
    counted_dup, total_dup = phone_check.record_phone_report(num, telegram_user_id=101)
    assert counted_dup is False and total_dup == 1

    # Reports from 2 more distinct users escalate badge to HIGH RISK
    phone_check.record_phone_report(num, telegram_user_id=102)
    phone_check.record_phone_report(num, telegram_user_id=103)
    escalated = phone_check.check_phone_number(num)
    assert escalated.community_reports == 3
    assert "HIGH RISK" in escalated.risk_badge


def test_sqlite_analytics_fallback(tmp_path: Path) -> None:
    db_file = tmp_path / "analytics_test.db"
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            """
            CREATE TABLE scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                input_type TEXT,
                risk_level TEXT,
                final_score REAL,
                category TEXT,
                latency_ms INTEGER,
                user_helpful INTEGER,
                user_correction TEXT
            )
            """
        )
        conn.execute(
            "INSERT INTO scan_logs (input_type, risk_level, final_score, category, latency_ms, user_helpful, user_correction) "
            "VALUES ('text', 'HIGH', 0.90, 'job_trafficking_scam', 420, 1, '')"
        )
        conn.commit()

    stats = compute_bot_stats(db_file)
    assert stats.total_scans == 1
    assert stats.high_risk_count == 1
    assert stats.top_categories == [("job_trafficking_scam", 1)]
    formatted = format_stats_message(stats)
    assert "Total Scans: 1" in formatted