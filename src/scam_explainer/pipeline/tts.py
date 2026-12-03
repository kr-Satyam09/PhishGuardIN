import asyncio
from pathlib import Path

import edge_tts

from scam_explainer.config import settings

VOICE_MAP: dict[str, str] = {
    "en": "en-IN-NeerjaNeural",
    "hi": "hi-IN-SwaraNeural",
    "mr": "mr-IN-AarohiNeural",
    "bn": "bn-IN-TanishaaNeural",
    "ta": "ta-IN-PallaviNeural",
    "te": "te-IN-ShrutiNeural",
    "gu": "gu-IN-DhwaniNeural",
    "kn": "kn-IN-SapnaNeural",
}


async def synthesize_voice_note(
    text: str,
    output_ogg_path: Path,
    lang: str = "en",
    voice: str | None = None,
    rate: str | None = None,
) -> Path:
    """Generates a native-language MP3 via edge-tts and transcodes to Telegram OGG/Opus."""
    voice_name = voice or VOICE_MAP.get(lang, VOICE_MAP["en"])
    speech_rate = rate or settings.tts_rate
    temp_mp3 = output_ogg_path.with_suffix(".mp3")

    try:
        communicate = edge_tts.Communicate(text=text, voice=voice_name, rate=speech_rate)
        await communicate.save(str(temp_mp3))

        proc = await asyncio.create_subprocess_exec(
            "ffmpeg",
            "-y",
            "-i",
            str(temp_mp3),
            "-c:a",
            "libopus",
            "-b:a",
            "32k",
            str(output_ogg_path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        return_code = await proc.wait()
        if return_code != 0:
            raise RuntimeError(f"FFmpeg failed with exit code {return_code}")
        return output_ogg_path
    finally:
        if temp_mp3.exists():
            temp_mp3.unlink(missing_ok=True)