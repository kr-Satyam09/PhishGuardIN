"""Shared Gemini API client with automatic multi-model fallback for 503/quota spikes."""

import logging
from typing import Any

from scam_explainer.config import settings

logger = logging.getLogger(__name__)

# Active multimodal models ordered from fastest/most reliable free-tier to backup
GEMINI_FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-3.5-flash-lite",
    "gemini-3.6-flash",
    "gemini-3.8-flash",
    "gemini-3.1-flash-lite",
)

_client: Any | None = None


def get_gemini_client() -> Any:
    """Returns a cached google-genai Client instance."""
    global _client
    if _client is None:
        from google import genai

        _client = genai.Client(api_key=settings.gemini_api_key)
    return _client


def get_candidate_models() -> list[str]:
    """Returns deduplicated model priority list starting with settings.gemini_model."""
    configured = (settings.gemini_model or "").strip()
    ordered = [configured, *GEMINI_FALLBACK_MODELS] if configured else list(GEMINI_FALLBACK_MODELS)
    return list(dict.fromkeys(m for m in ordered if m))


def generate_text(contents: Any, *, task_name: str = "gemini", min_chars: int = 1) -> str:
    """Runs generate_content across candidate models until one returns valid text."""
    if not settings.gemini_api_key:
        raise RuntimeError("GEMINI_API_KEY is not configured.")

    client = get_gemini_client()
    last_exc: Exception | None = None

    for model_name in get_candidate_models():
        try:
            resp = client.models.generate_content(model=model_name, contents=contents)
            text = (resp.text or "").strip()
            if len(text) >= min_chars:
                logger.info("Gemini %s succeeded via %s (%d chars)", task_name, model_name, len(text))
                return text
        except Exception as exc:
            last_exc = exc
            logger.warning(
                "Gemini %s failed on %s (%r); trying next fallback...",
                task_name,
                model_name,
                exc,
            )

    if last_exc is not None:
        raise last_exc
    return ""