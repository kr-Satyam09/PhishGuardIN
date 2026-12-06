import logging
from pathlib import Path
from typing import Any

from scam_explainer.config import settings
from scam_explainer.pipeline.gemini_client import generate_text

logger = logging.getLogger(__name__)

_IMAGE_MIME_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}


class ScreenshotOCR:
    """Lazy-loaded PaddleOCR wrapper with automatic Gemini Vision fallback on cloud."""

    def __init__(self, lang: str | None = None) -> None:
        self.lang = lang or settings.ocr_lang
        self._engine: Any | None = None
        self._unavailable: bool = False

    def _get_engine(self) -> Any | None:
        if self._unavailable:
            return None
        if self._engine is None:
            try:
                from paddleocr import PaddleOCR
            except ImportError:
                logger.info("paddleocr is not installed; using Gemini Vision OCR fallback")
                self._unavailable = True
                return None

            self._engine = PaddleOCR(
                lang=self.lang,
                use_doc_orientation_classify=False,
                use_doc_unwarping=False,
                use_textline_orientation=False,
            )
        return self._engine

    def _extract_with_gemini(self, image_path: Path) -> str:
        if not settings.gemini_api_key:
            return ""
        try:
            from google.genai import types

            mime_type = _IMAGE_MIME_TYPES.get(image_path.suffix.lower(), "image/jpeg")
            image_bytes = image_path.read_bytes()

            text = generate_text(
                [
                    types.Part.from_bytes(data=image_bytes, mime_type=mime_type),
                    (
                        "Extract ALL visible text from this screenshot verbatim "
                        "(including headings, body text, buttons, URLs, phone numbers, and UPI IDs). "
                        "Output ONLY the extracted plain text with no extra commentary. "
                        "If there is no readable text, output NONE."
                    ),
                ],
                task_name="ocr",
            )
            if text and text.upper() != "NONE":
                return text
            return ""
        except Exception as exc:
            logger.warning("Gemini Vision OCR failed: %r", exc)
            return ""

    def extract_text(self, image_path: Path) -> str:
        """Runs local PaddleOCR if available, otherwise falls back to Gemini Vision."""
        engine = self._get_engine()
        if engine is None:
            return self._extract_with_gemini(image_path)

        results = engine.predict(str(image_path))

        lines: list[str] = []
        for res in results:
            rec_texts = (
                res.get("rec_texts", [])
                if isinstance(res, dict)
                else getattr(res, "rec_texts", [])
            )
            if not rec_texts and hasattr(res, "__getitem__"):
                try:
                    rec_texts = res["rec_texts"]
                except (KeyError, TypeError):
                    rec_texts = []
            lines.extend(str(t).strip() for t in rec_texts if str(t).strip())

        extracted = " ".join(lines).strip()
        if not extracted and settings.gemini_api_key:
            return self._extract_with_gemini(image_path)
        logger.info("OCR extracted %d characters from screenshot", len(extracted))
        return extracted