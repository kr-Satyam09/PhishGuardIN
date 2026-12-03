import pytest
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ScamCategory


@pytest.mark.asyncio
async def test_flags_fake_bank_spoofing_and_apk() -> None:
    engine = DeterministicRuleEngine()
    text = "Urgent! SBI YONO blocked. Download http://sbi-kyc-update.xyz/update.apk immediately."
    res = await engine.evaluate(text, expand_links=False)

    assert res.risk_score >= 0.7
    assert "brand_spoofing" in res.flags
    assert "apk_download" in res.flags
    assert "suspicious_tld" in res.flags
    assert res.suspected_category == ScamCategory.BANK_KYC


@pytest.mark.asyncio
async def test_flags_electricity_callback_after_pii_redaction() -> None:
    engine = DeterministicRuleEngine()
    scrubbed = scrub_pii(
        "Your electricity power will be disconnect tonight at 9.30 pm. Call officer 9876543210."
    ).sanitized_text
    res = await engine.evaluate(scrubbed, expand_links=False)

    assert "personal_callback_phone" in res.flags
    assert "urgency_pressure" in res.flags
    assert res.suspected_category == ScamCategory.UTILITY_THREAT


@pytest.mark.asyncio
async def test_legitimate_otp_stays_low_risk() -> None:
    engine = DeterministicRuleEngine()
    res = await engine.evaluate(
        "Your OTP for login is 482910. Valid for 5 minutes. Do not share with anyone.",
        expand_links=False,
    )
    assert res.risk_score < 0.2
    assert res.flags == []
