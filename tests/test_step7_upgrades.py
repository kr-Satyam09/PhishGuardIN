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


def test_safe_personal_dinner_and_myjio_stay_low(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    dinner = (
        "Hey Rohan, I finally landed in Mumbai! Are we still on for dinner at "
        "Bandra tonight around 8? Let me know if you need me to pick anything up on the way. — Kavya"
    )
    r1 = asyncio.run(rules.evaluate(dinner, expand_links=False, check_domain_age=False))
    ml_safe = ClassifierResult(scam_probability=0.35, predicted_category=ScamCategory.SAFE, model_name="test")
    lvl1, score1, _, _, _, _ = asyncio.run(offline_explainer.build(dinner, r1, ml_safe, lang="en"))
    assert lvl1 == RiskLevel.LOW and score1 < 0.30

    jio = (
        "Support made simple. Get instant answers anytime in the Contact Us section "
        "of the MyJio app or request a callback. Tap https://tiny.jio.com/SSMJioCLBKC0 to get started."
    )
    r2 = asyncio.run(rules.evaluate(jio, expand_links=False, check_domain_age=False))
    assert "official_domain_only" in r2.trust_signals
    lvl2, score2, _, _, _, _ = asyncio.run(offline_explainer.build(jio, r2, ml_safe, lang="en"))
    assert lvl2 == RiskLevel.LOW and score2 <= 0.28


def test_dec14_echallan_vercel_scam_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "E-Challan INR.1000 Generated: Vehicle KA03LM0719 Challan\n\n"
        "129726G1092445 paynow:\n\nparivahansevain-ogimufkm2-king-ea\n\nc3.vercel.app RTO.MORTH"
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "free_hosting_url" in rule_res.flags
    assert "fake_gov_challan" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.69, predicted_category=ScamCategory.GENERIC_SCAM, model_name="test"
    )
    risk_level, score, _, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85


def test_dec15_upi_qr_pin_cashback_scam_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Your recent payment of ₹1,850 to Metro Mart failed, and a cashback voucher "
        "of ₹500 has been credited to your merchant ID. Scan the attached QR code in "
        "your UPI app and enter your PIN to claim ₹2,350 directly to your bank account. "
        "Offer expires in 30 minutes."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "upi_pin_receive_scam" in rule_res.flags
    assert "upi_qr_receive_scam" in rule_res.flags
    assert "urgency_pressure" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.90, predicted_category=ScamCategory.UPI_LOTTERY, model_name="test"
    )
    risk_level, score, category, explanation, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.UPI_LOTTERY
    assert "upi pin" in explanation.lower()


def test_dec15_olx_army_qr_pin_scam_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Hi, I saw your listing for the sofa set and I'm ready to pay the full 12,000 right now. "
        "I'm sending my delivery guy in an hour. Since I'm using a business army account, scan "
        "this QR code and enter your UPI PIN so the 12,000 gets released to your account immediately."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "upi_pin_receive_scam" in rule_res.flags
    assert "upi_qr_receive_scam" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.75, predicted_category=ScamCategory.GENERIC_SCAM, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.UPI_LOTTERY


def test_dec15_india_post_qr_redelivery_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "India Post: Your parcel #IN8849201 could not be delivered due to an incomplete "
        "address. Scan the QR code below to update your delivery details and pay a ₹15 "
        "redelivery fee within 12 hours, or the package will be returned to sender."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "qr_fee_lure" in rule_res.flags
    assert "urgency_pressure" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.90, predicted_category=ScamCategory.PARCEL_CUSTOMS, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.75
    assert category == ScamCategory.PARCEL_CUSTOMS


def test_dec15_netbanking_kyc_hyphenated_phone_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Dear Customer, your NetBanking services will be suspended today at 5:00 PM due "
        "to incomplete PAN Card KYC. To keep your account active, reply with your "
        "registered mobile number or call our KYC desk immediately at +91-98765-43210"
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert rule_res.has_phone is True
    assert "personal_callback_phone" in rule_res.flags
    assert "account_suspension_threat" in rule_res.flags
    assert "urgency_pressure" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.95, predicted_category=ScamCategory.BANK_KYC, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.BANK_KYC


def test_dec15_tcs_job_deposit_scam_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "TCS Careers: Congratulations! Your profile has been shortlisted for the Associate "
        "Analyst role (Package: 8.4 LPA). Complete your mandatory background verification "
        "deposit of 1,499 (100% refundable) to generate your interview pass: "
        "https://tcs-onboard-verify.example.com"
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "brand_spoofing" in rule_res.flags
    assert "job_fee_scam" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.80, predicted_category=ScamCategory.JOB_SCAM, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.JOB_SCAM


def test_dec15_youtube_maps_telegram_task_scam_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = (
        "Hello! We are hiring 50 part-time remote assistants to subscribe to YouTube channels "
        "and rate Google Maps locations. Earn 200 per task and 3,500–7,000 daily from your phone "
        "with zero investment! Message HR Priya on Telegram @Priya_HR_Tasks to get your first 300 welcome bonus."
    )
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert "online_task_job_scam" in rule_res.flags

    ml_stub = ClassifierResult(
        scam_probability=0.86, predicted_category=ScamCategory.JOB_SCAM, model_name="test"
    )
    risk_level, score, category, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.85
    assert category == ScamCategory.JOB_SCAM


def test_dec15_fedex_and_trai_digital_arrest_high_risk(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    fedex = (
        "URGENT CUSTOMS ALERT: A FedEx parcel (AWB-77482910) booked under your Aadhaar ID to "
        "Thailand has been seized at Mumbai Airport containing 4 fake passports and 180g MDMA. "
        "An FIR has been filed. Connect immediately on WhatsApp Video Call with Cyber Officer "
        "Rajeev Sharma at +91-98765-01928 within 1 hour to avoid arrest."
    )
    r_fedex = asyncio.run(rules.evaluate(fedex, expand_links=False, check_domain_age=False))
    assert "digital_arrest_threat" in r_fedex.flags
    assert "personal_callback_phone" in r_fedex.flags

    ml_da = ClassifierResult(
        scam_probability=0.85, predicted_category=ScamCategory.DIGITAL_ARREST, model_name="test"
    )
    lvl1, score1, cat1, _, _, _ = asyncio.run(offline_explainer.build(fedex, r_fedex, ml_da, lang="en"))
    assert lvl1 == RiskLevel.HIGH and score1 >= 0.85 and cat1 == ScamCategory.DIGITAL_ARREST

    trai = (
        "TRAI FINAL WARNING: All mobile numbers linked to your ID will be deactivated in 2 hours "
        "due to illegal extortion calls reported at Delhi Cyber Cell (Case DL-9042). To prevent an "
        "immediate non-bailable arrest warrant, join Skype ID live:cybercrime.desk.delhi right now "
        "to record your statement."
    )
    r_trai = asyncio.run(rules.evaluate(trai, expand_links=False, check_domain_age=False))
    assert "digital_arrest_threat" in r_trai.flags
    lvl2, score2, cat2, _, _, _ = asyncio.run(offline_explainer.build(trai, r_trai, ml_da, lang="en"))
    assert lvl2 == RiskLevel.HIGH and score2 >= 0.85 and cat2 == ScamCategory.DIGITAL_ARREST


def test_high_confidence_ml_not_capped_when_no_trust_signals(
    offline_explainer: PlainLanguageExplainer,
) -> None:
    rules = DeterministicRuleEngine()
    msg = "Transfer verification deposit now to release your pending settlement."
    rule_res = asyncio.run(rules.evaluate(msg, expand_links=False, check_domain_age=False))
    assert rule_res.trust_signals == []

    ml_stub = ClassifierResult(
        scam_probability=0.92, predicted_category=ScamCategory.GENERIC_SCAM, model_name="test"
    )
    risk_level, score, _, _, _, _ = asyncio.run(
        offline_explainer.build(msg, rule_res, ml_stub, lang="en")
    )
    assert risk_level == RiskLevel.HIGH
    assert score >= 0.75


def test_phone_check_helplines_prefixes_and_community_reports(isolated_phone_db) -> None:
    h_child = phone_check.check_phone_number("1098")
    assert "OFFICIAL HELPLINE" in h_child.risk_badge
    assert h_child.can_report is False

    intl = phone_check.check_phone_number("+85512345678")
    assert "HIGH RISK" in intl.risk_badge

    assert "160" in phone_check.check_phone_number("1600123456").risk_badge
    assert "140" in phone_check.check_phone_number("1409123456").risk_badge

    num = "+919876543210"
    initial = phone_check.check_phone_number(num)
    assert initial.region_info == "India"
    assert initial.community_reports == 0
    assert initial.can_report is True

    counted_1, total_1 = phone_check.record_phone_report(num, telegram_user_id=101)
    assert counted_1 is True and total_1 == 1

    counted_dup, total_dup = phone_check.record_phone_report(num, telegram_user_id=101)
    assert counted_dup is False and total_dup == 1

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