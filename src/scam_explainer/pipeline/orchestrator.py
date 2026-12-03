import asyncio
import json
import tempfile
import time
from pathlib import Path

from scam_explainer.config import settings
from scam_explainer.db.database import SessionLocal, init_db
from scam_explainer.db.models import ScanLog, UserPreference
from scam_explainer.pipeline.classifier import ScamClassifier
from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.ocr import ScreenshotOCR
from scam_explainer.pipeline.qr import ScreenshotQRScanner, build_qr_context
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import AnalysisResult
from scam_explainer.pipeline.asr import AudioTranscriber


class ScamPipeline:
    """Chains Stages 2 through 6, persists user language, and cleans temp media."""

    def __init__(self) -> None:
        init_db()
        self.ocr = ScreenshotOCR()
        self.qr_scanner = ScreenshotQRScanner()
        self.asr = AudioTranscriber()
        self.rules = DeterministicRuleEngine()
        self.classifier = ScamClassifier()
        self.explainer = PlainLanguageExplainer()

    def get_user_language(self, telegram_user_id: int) -> str:
        with SessionLocal() as db:
            pref = db.get(UserPreference, telegram_user_id)
            return pref.language if pref else settings.default_language

    def set_user_language(self, telegram_user_id: int, lang: str) -> None:
        with SessionLocal() as db:
            pref = db.get(UserPreference, telegram_user_id)
            if pref is None:
                db.add(UserPreference(telegram_user_id=telegram_user_id, language=lang))
            else:
                pref.language = lang
            db.commit()

    async def analyze_text(
        self,
        raw_text: str,
        input_type: str = "text",
        lang: str = "en",
    ) -> AnalysisResult:
        start = time.perf_counter()

        redaction = scrub_pii(raw_text)
        rule_result = await self.rules.evaluate(redaction.sanitized_text)
        ml_result = self.classifier.predict(redaction.sanitized_text)

        (
            risk_level,
            final_score,
            category,
            local_script,
            en_summary,
            badge,
        ) = await self.explainer.build(
            sanitized_text=redaction.sanitized_text,
            rule_result=rule_result,
            ml_result=ml_result,
            lang=lang,
        )

        latency_ms = int((time.perf_counter() - start) * 1000)
        log_id = self._log_scan(
            input_type=input_type,
            risk_level=risk_level.value,
            final_score=final_score,
            category=category.value,
            flags=rule_result.flags,
            model_name=ml_result.model_name,
            latency_ms=latency_ms,
        )

        return AnalysisResult(
            risk_level=risk_level,
            final_score=final_score,
            category=category,
            language=lang,
            flags=rule_result.flags,
            trust_signals=rule_result.trust_signals,
            redacted_text=redaction.sanitized_text,
            explanation_local=local_script,
            explanation_en=en_summary,
            badge=badge,
            latency_ms=latency_ms,
            log_id=log_id,
        )

    async def analyze_screenshot(
        self,
        image_bytes: bytes,
        lang: str = "en",
        caption: str = "",
    ) -> AnalysisResult:
        with tempfile.TemporaryDirectory() as tmp_dir:
            img_path = Path(tmp_dir) / "forwarded.jpg"
            img_path.write_bytes(image_bytes)
            extracted_text = await asyncio.to_thread(self.ocr.extract_text, img_path)
            qr_result = await asyncio.to_thread(self.qr_scanner.scan, img_path)

        qr_context = build_qr_context(qr_result)
        combined_text = " ".join(part for part in (caption.strip(), extracted_text, qr_context) if part).strip()

        if not combined_text:
            raise ValueError("Could not read text or a QR code from that screenshot. Please send a clearer image.")

        return await self.analyze_text(combined_text, input_type="screenshot", lang=lang)

    async def analyze_audio(
        self,
        audio_bytes: bytes,
        filename: str = "voice.ogg",
        lang: str = "en",
    ) -> AnalysisResult:
        suffix = Path(filename).suffix or ".ogg"
        with tempfile.TemporaryDirectory() as tmp_dir:
            audio_path = Path(tmp_dir) / f"incoming{suffix}"
            audio_path.write_bytes(audio_bytes)
            transcript = await asyncio.to_thread(self.asr.transcribe, audio_path)

        if not transcript:
            raise ValueError(
                "Could not hear clear speech in that audio. Please send a clearer voice note or call recording."
            )

        return await self.analyze_text(transcript, input_type="call_audio", lang=lang)

    def _log_scan(
        self,
        input_type: str,
        risk_level: str,
        final_score: float,
        category: str,
        flags: list[str],
        model_name: str,
        latency_ms: int,
    ) -> int:
        with SessionLocal() as db:
            row = ScanLog(
                input_type=input_type,
                risk_level=risk_level,
                final_score=final_score,
                category=category,
                flags_json=json.dumps(flags),
                model_name=model_name,
                latency_ms=latency_ms,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            return row.id

    def record_feedback(self, log_id: int, helpful: bool) -> None:
        with SessionLocal() as db:
            row = db.get(ScanLog, log_id)
            if row is not None:
                row.user_helpful = helpful
                db.commit()
                
    def record_correction(self, log_id: int, actual_label: str) -> None:
        if actual_label not in {"safe", "scam"}:
            return
        with SessionLocal() as db:
            row = db.get(ScanLog, log_id)
            if row is not None:
                row.user_correction = actual_label
                db.commit()