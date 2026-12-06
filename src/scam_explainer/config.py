from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env", env_file_encoding="utf-8", extra="ignore"
    )

    telegram_bot_token: str = ""
    database_url: str = f"sqlite:///{BASE_DIR / 'scam_explainer.db'}"
    database_path: str = ""
    default_language: str = "en"
    tts_rate: str = "-8%"
    ocr_lang: str = "hi"

    # Optional: set GEMINI_API_KEY in .env for LLM-polished replies, ASR, and cloud OCR
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    enable_rdap_lookup: bool = True
    admin_user_ids: str = ""

    rate_limit_max_requests: int = 5
    rate_limit_window_seconds: int = 60
    max_text_chars: int = 4000
    max_image_mb: float = 10.0
    max_audio_duration_seconds: int = 180
    max_audio_mb: float = 10.0

    blocklist_path: Path = BASE_DIR / "data" / "blocklists" / "scam_keywords.json"
    i18n_templates_path: Path = BASE_DIR / "data" / "templates" / "explanations_i18n.json"
    baseline_model_path: Path = BASE_DIR / "models" / "baseline_clf.joblib"

    @property
    def admin_id_set(self) -> set[int]:
        ids: set[int] = set()
        for raw in self.admin_user_ids.split(","):
            raw = raw.strip()
            if raw.isdigit():
                ids.add(int(raw))
        return ids

    @property
    def resolved_database_path(self) -> Path:
        if self.database_path.strip():
            return Path(self.database_path.strip())
        if self.database_url.startswith("sqlite:///"):
            return Path(self.database_url.removeprefix("sqlite:///"))
        return BASE_DIR / "scam_explainer.db"


settings = Settings()