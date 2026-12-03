from scam_explainer.bot.telegram_app import (
    CHAKSHU_URL,
    CYBERCRIME_URL,
    _action_keyboard,
    _correction_keyboard,
)
from scam_explainer.db.database import SessionLocal
from scam_explainer.db.models import ScanLog
from scam_explainer.pipeline.orchestrator import ScamPipeline
from scam_explainer.schemas import AnalysisResult, RiskLevel, ScamCategory


def _make_result(risk_level: RiskLevel, log_id: int = 42) -> AnalysisResult:
    return AnalysisResult(
        risk_level=risk_level,
        final_score=0.90 if risk_level == RiskLevel.HIGH else 0.10,
        category=ScamCategory.BANK_KYC if risk_level == RiskLevel.HIGH else ScamCategory.SAFE,
        language="hi",
        flags=["brand_spoofing"] if risk_level == RiskLevel.HIGH else [],
        trust_signals=[],
        redacted_text="sample",
        explanation_local="sample local",
        explanation_en="sample en",
        badge="badge",
        latency_ms=100,
        log_id=log_id,
    )


def test_high_risk_keyboard_includes_official_reporting_links() -> None:
    kb = _action_keyboard(_make_result(RiskLevel.HIGH, log_id=7))
    assert kb is not None
    urls = [btn.url for row in kb.inline_keyboard for btn in row if btn.url]
    assert CHAKSHU_URL in urls
    assert CYBERCRIME_URL in urls


def test_low_risk_keyboard_omits_reporting_links() -> None:
    kb = _action_keyboard(_make_result(RiskLevel.LOW, log_id=8))
    assert kb is not None
    urls = [btn.url for row in kb.inline_keyboard for btn in row if btn.url]
    assert urls == []


def test_correction_keyboard_has_safe_and_scam_callbacks() -> None:
    kb = _correction_keyboard(99)
    callbacks = [btn.callback_data for row in kb.inline_keyboard for btn in row]
    assert "corr:99:safe" in callbacks
    assert "corr:99:scam" in callbacks


def test_pipeline_records_user_correction() -> None:
    pipe = ScamPipeline()
    log_id = pipe._log_scan(
        input_type="text",
        risk_level="HIGH",
        final_score=0.88,
        category="bank_kyc",
        flags=["brand_spoofing"],
        model_name="test",
        latency_ms=50,
    )
    pipe.record_feedback(log_id, helpful=False)
    pipe.record_correction(log_id, actual_label="safe")

    with SessionLocal() as db:
        row = db.get(ScanLog, log_id)
        assert row is not None
        assert row.user_helpful is False
        assert row.user_correction == "safe"