import pytest

from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.qr import build_qr_context, parse_qr_payloads
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ClassifierResult, RiskLevel, ScamCategory


def test_parses_upi_payment_qr_payload() -> None:
    payload = "upi://pay?pa=fraudster@okaxis&pn=Cashback%20Desk&am=4999.00&cu=INR&tn=Refund"
    res = parse_qr_payloads([payload])

    assert res.upi_payment_found is True
    assert res.upi_payee_name == "Cashback Desk"
    assert res.upi_amount == "4999.00"
    assert res.upi_note == "Refund"

    ctx = build_qr_context(res)
    assert "[QR_UPI_PAYMENT]" in ctx
    assert "4999.00" in ctx
    assert "fraudster@okaxis" not in ctx


def test_parses_phishing_url_inside_qr() -> None:
    res = parse_qr_payloads(["http://sbi-kyc-update.xyz/update.apk"])
    assert res.upi_payment_found is False
    assert res.qr_urls == ["http://sbi-kyc-update.xyz/update.apk"]
    assert "sbi-kyc-update.xyz" in build_qr_context(res)


@pytest.mark.asyncio
async def test_scan_to_receive_cashback_qr_is_high_risk() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()

    qr_res = parse_qr_payloads(["upi://pay?pa=scam@ybl&pn=Reward&am=2500&cu=INR"])
    combined = f"Scan this QR code to receive Rs 2500 cashback in your bank account! {build_qr_context(qr_res)}"
    scrubbed = scrub_pii(combined).sanitized_text

    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    ml_res = ClassifierResult(
        scam_probability=0.50, predicted_category=ScamCategory.GENERIC_SCAM, model_name="test"
    )

    level, score, category, hi_text, _, _ = await explainer.build(
        scrubbed, rule_res, ml_res, lang="hi"
    )

    assert "upi_qr_receive_scam" in rule_res.flags
    assert level == RiskLevel.HIGH
    assert score >= 0.70
    assert category == ScamCategory.UPI_LOTTERY
    assert "यूपीआई पिन" in hi_text