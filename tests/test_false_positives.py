import pytest

from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ClassifierResult, RiskLevel, ScamCategory


@pytest.mark.asyncio
async def test_genuine_indian_bank_branch_notice_is_safe() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()
    msg = (
        "Dear Customer, KYC re-verification is due for your Indian Bank account. "
        "Please visit your nearest branch with Aadhaar and PAN."
    )
    scrubbed = scrub_pii(msg).sanitized_text
    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    # Even if a noisy ML model predicts 0.80 scam, safe_branch_visit must protect it
    noisy_ml = ClassifierResult(
        scam_probability=0.80, predicted_category=ScamCategory.BANK_KYC, model_name="test"
    )

    level, score, category, hi_text, _, _ = await explainer.build(
        scrubbed, rule_res, noisy_ml, lang="hi"
    )
    assert level == RiskLevel.LOW
    assert score < 0.30
    assert category == ScamCategory.SAFE
    assert "बैंक शाखा" in hi_text


@pytest.mark.asyncio
async def test_genuine_jio_promo_is_promotional_not_upi_lottery() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()
    msg = (
        "Congratulations! Enjoy extra 2GB free data pack on your Jio recharge plan. "
        "Check details at https://www.jio.com/en-in/offers"
    )
    scrubbed = scrub_pii(msg).sanitized_text
    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    noisy_ml = ClassifierResult(
        scam_probability=0.88, predicted_category=ScamCategory.UPI_LOTTERY, model_name="test"
    )

    level, score, category, _, en_text, _ = await explainer.build(
        scrubbed, rule_res, noisy_ml, lang="en"
    )
    assert level == RiskLevel.LOW
    assert score < 0.30
    assert category == ScamCategory.PROMOTIONAL
    assert "jio.com" in en_text
    assert "lottery" not in en_text.lower()


@pytest.mark.asyncio
async def test_fake_canva_subscription_is_not_labeled_upi_lottery() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()
    msg = (
        "Congratulations! Get a free 12-month Canva Pro subscription. "
        "Claim now at http://canva-free-pro.xyz/claim"
    )
    scrubbed = scrub_pii(msg).sanitized_text
    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    noisy_ml = ClassifierResult(
        scam_probability=0.90, predicted_category=ScamCategory.UPI_LOTTERY, model_name="test"
    )

    level, _, category, hi_text, en_text, _ = await explainer.build(
        scrubbed, rule_res, noisy_ml, lang="hi"
    )
    assert level == RiskLevel.HIGH
    assert category == ScamCategory.SUBSCRIPTION_OFFER_SCAM
    assert "Canva" in en_text
    assert "सब्सक्रिप्शन" in hi_text
    assert "यूपीआई" not in hi_text


@pytest.mark.asyncio
async def test_phone_only_bank_scam_does_not_mention_clicking_links() -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()
    msg = (
        "Urgent: Your SBI bank account is going to be blocked today due to KYC. "
        "Call officer 9876543210 immediately."
    )
    scrubbed = scrub_pii(msg).sanitized_text
    rule_res = await rules.evaluate(scrubbed, expand_links=False)
    ml_res = ClassifierResult(
        scam_probability=0.85, predicted_category=ScamCategory.BANK_KYC, model_name="test"
    )

    level, _, category, hi_text, en_text, _ = await explainer.build(
        scrubbed, rule_res, ml_res, lang="hi"
    )
    assert level == RiskLevel.HIGH
    assert category == ScamCategory.BANK_KYC
    assert "click the link" not in en_text.lower()
    assert "क्लिक न करें" not in hi_text
    assert "कॉल न करें" in hi_text