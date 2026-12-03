import re
import pytest

from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.schemas import ClassifierResult, RiskLevel, RuleCheckResult, ScamCategory


@pytest.mark.asyncio
async def test_builds_pure_devanagari_hindi_warning_for_high_risk_scam() -> None:
    explainer = PlainLanguageExplainer()
    rule_res = RuleCheckResult(
        risk_score=0.85,
        flags=["brand_spoofing", "suspicious_tld"],
        suspicious_domains=["sbi-kyc-update.xyz"],
        has_url=True,
        has_phone=False,
        detected_brand="SBI",
        suspected_category=ScamCategory.BANK_KYC,
    )
    ml_res = ClassifierResult(
        scam_probability=0.92,
        predicted_category=ScamCategory.BANK_KYC,
        model_name="tfidf_char_logreg_v1",
    )

    level, score, category, hi_text, _, badge = await explainer.build(
        sanitized_text="SBI account blocked update at http://sbi-kyc-update.xyz",
        rule_result=rule_res,
        ml_result=ml_res,
        lang="hi",
    )

    assert level == RiskLevel.HIGH
    assert score >= 0.80
    assert category == ScamCategory.BANK_KYC
    assert "सावधान" in hi_text
    assert "लिंक पर बिल्कुल क्लिक न करें" in hi_text
    # Ensure zero Romanized 'par' or 'mein' words slip into Hindi TTS text
    assert not re.search(r"\b(par|mein|karein)\b", hi_text, re.IGNORECASE)
    assert "🔴" in badge