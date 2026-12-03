import logging
from pathlib import Path
from typing import Any

from scam_explainer.config import settings

logger = logging.getLogger(__name__)


class ScreenshotOCR:
    """Lazy-loaded PaddleOCR v3 wrapper with graceful fallback when PaddleOCR is omitted."""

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
                logger.info("paddleocr is not installed; skipping local OCR (using QR/Gemini fallback)")
                self._unavailable = True
                return None

            self._engine = PaddleOCR(
                lang=self.lang,
                use_doc_orientation_classify=False,
                use_doc_unwarping=False,
                use_textline_orientation=False,
            )
        return self._engine

    def extract_text(self, image_path: Path) -> str:
        """Runs OCR on a local image path and joins recognized text lines."""
        engine = self._get_engine()
        if engine is None:
            return ""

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
        logger.info("OCR extracted %d characters from screenshot", len(extracted))
        return extracted