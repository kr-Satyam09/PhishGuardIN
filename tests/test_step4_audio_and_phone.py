import pytest

from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.orchestrator import ScamPipeline
from scam_explainer.pipeline.phone_check import check_phone_number
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.qr import build_qr_context, parse_qr_payloads
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ClassifierResult, RiskLevel, ScamCategory


def test_checknumber_flags_high_risk_international_prefix() -> None:
    res = check_phone_number("+855 12 345 678")
    assert "HIGH RISK" in res.risk_badge
    assert "high_risk_international_prefix" in res.flags


def test_checknumber_identifies_official_1930_helpline() -> None:
    res = check_phone_number("1930")
    assert "OFFICIAL HELPLINE" in res.risk_badge
    assert "official_helpline" in res.flags


def test_checknumber_identifies_trai_160_and_140_series() -> None:
    res_160 = check_phone_number("1600123456")
    assert "trai_160_service_series" in res_160.flags

    res_140 = check_phone_number("1409123456")
    assert "trai_140_telemarketing" in res_140.flags


def test_checknumber_warns_on_personal_indian_mobile() -> None:
    res = check_phone_number("9876543210")
    assert res.normalized == "+919876543210"
    assert "personal_indian_mobile" in res.flags


@pytest.mark.asyncio
async def test_plain_personal_upi_qr_without_scam_lure_is_safe() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()
    qr_res = parse_qr_payloads(["upi://pay?pa=user@okhdfcbank&pn=Satyam%20Kumar"])
    combined = f"Satyam Kumar Scan to pay with any UPI app {build_qr_context(qr_res)}"
    scrubbed = scrub_pii(combined).sanitized_text

    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    noisy_ml = ClassifierResult(
        scam_probability=0.75, predicted_category=ScamCategory.RELATIVE_EMERGENCY, model_name="test"
    )
    level, score, _, _, _, _ = await explainer.build(scrubbed, rule_res, noisy_ml, lang="en")
    assert "standard_upi_qr" in rule_res.trust_signals
    assert level == RiskLevel.LOW
    assert score < 0.30


@pytest.mark.asyncio
async def test_analyze_audio_catches_digital_arrest_call(monkeypatch: pytest.MonkeyPatch) -> None:
    pipe = ScamPipeline()

    def _fake_transcribe(_path) -> str:
        return (
            "This is Mumbai Crime Branch CBI officer. An FIR has been registered against your Aadhaar "
            "for money laundering. Stay on Skype video call for digital arrest verification and do not tell family."
        )

    monkeypatch.setattr(pipe.asr, "transcribe", _fake_transcribe)

    result = await pipe.analyze_audio(b"fake-audio-bytes", filename="call.ogg", lang="hi")
    assert result.risk_level == RiskLevel.HIGH
    assert result.category == ScamCategory.DIGITAL_ARREST
    assert "डिजिटल अरेस्ट" in result.explanation_local