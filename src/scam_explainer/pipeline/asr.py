"""Speech-to-Text (ASR) for Telegram voice notes and call recordings.

Uses Gemini native audio transcription when GEMINI_API_KEY is configured (accurate on
Hinglish & regional Indian languages, zero extra RAM, no Windows Paddle/DLL conflicts),
with an automatic local faster-whisper fallback (vad_filter=False).
"""

import logging
from pathlib import Path

from scam_explainer.config import settings

logger = logging.getLogger(__name__)

_MIME_TYPES = {
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".mp3": "audio/mp3",
    ".wav": "audio/wav",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".flac": "audio/flac",
}


class AudioTranscriber:
    def __init__(self, model_size: str = "base", compute_type: str = "int8") -> None:
        self.model_size = model_size
        self.compute_type = compute_type
        self._whisper_model = None

    def _transcribe_with_gemini(self, audio_path: Path) -> str:
        from google import genai
        from google.genai import types

        mime_type = _MIME_TYPES.get(audio_path.suffix.lower(), "audio/ogg")
        audio_bytes = audio_path.read_bytes()
        client = genai.Client(api_key=settings.gemini_api_key)

        # Try configured model first, then fallback models if one hits 503 high demand
        candidate_models = list(
            dict.fromkeys([
                settings.gemini_model,
                "gemini-3.5-flash-lite",
                "gemini-3.8-flash",
                "gemini-3.1-flash-lite",
            ])
        )

        last_exc: Exception | None = None
        for model_name in candidate_models:
            try:
                resp = client.models.generate_content(
                    model=model_name,
                    contents=[
                        types.Part.from_bytes(data=audio_bytes, mime_type=mime_type),
                        (
                            "Transcribe this audio accurately word-for-word in its spoken language "
                            "(English, Hindi, Hinglish, or regional Indian language). "
                            "Output ONLY the plain transcript text with no extra commentary."
                        ),
                    ],
                )
                text = (resp.text or "").strip()
                if text:
                    logger.info("Transcribed audio via Gemini (%s): %d chars", model_name, len(text))
                    return text
            except Exception as exc:
                last_exc = exc
                logger.warning("Gemini model %s failed (%r); trying next fallback...", model_name, exc)

        if last_exc:
            raise last_exc
        return ""

    def _transcribe_with_whisper(self, audio_path: Path) -> str:
        if self._whisper_model is None:
            try:
                from faster_whisper import WhisperModel
            except ImportError as exc:
                raise RuntimeError(
                    "Voice transcription is temporarily unavailable. Please try again in a moment."
                ) from exc

            logger.info("Loading faster-whisper model (%s, %s)...", self.model_size, self.compute_type)
            self._whisper_model = WhisperModel(
                self.model_size, device="cpu", compute_type=self.compute_type
            )

        # vad_filter=False avoids onnxruntime DLL conflicts with PaddlePaddle on Windows
        segments, info = self._whisper_model.transcribe(
            str(audio_path),
            beam_size=1,
            vad_filter=False,
        )
        text = " ".join(seg.text.strip() for seg in segments if seg.text and seg.text.strip()).strip()
        logger.info(
            "Transcribed audio via faster-whisper (%s): %d chars",
            getattr(info, "language", "unknown"),
            len(text),
        )
        return text

    def transcribe(self, audio_path: Path) -> str:
        """Transcribes an audio file (.ogg, .mp3, .wav, .m4a) into plain text."""
        if settings.gemini_api_key:
            try:
                text = self._transcribe_with_gemini(audio_path)
                if text:
                    return text
            except Exception as exc:
                logger.warning("Gemini audio transcription failed, falling back to Whisper: %r", exc)

        return self._transcribe_with_whisper(audio_path)