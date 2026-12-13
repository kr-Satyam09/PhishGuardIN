from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from scam_explainer.config import settings


class Base(DeclarativeBase):
    pass


def _normalize_database_url(raw_url: str) -> str:
    """Ensures PostgreSQL URLs use the psycopg3 driver (postgresql+psycopg://)."""
    url = raw_url.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url.removeprefix("postgres://")
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url.removeprefix("postgresql://")
    return url


DATABASE_URL = _normalize_database_url(settings.database_url)
IS_SQLITE = DATABASE_URL.startswith("sqlite")

if IS_SQLITE:
    engine = create_engine(
        DATABASE_URL,
        connect_args={"check_same_thread": False},
        future=True,
    )
else:
    engine = create_engine(
        DATABASE_URL,
        connect_args={"prepare_threshold": None},
        pool_pre_ping=True,
        pool_recycle=300,
        future=True,
    )

SessionLocal = sessionmaker(
    bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
)


def init_db() -> None:
    from scam_explainer.db import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    # Safe auto-migration for existing databases (preserves prior rows)
    if IS_SQLITE:
        with engine.begin() as conn:
            cols = {
                row[1]
                for row in conn.execute(text("PRAGMA table_info(scan_logs)")).fetchall()
            }
            if "user_correction" not in cols:
                conn.execute(
                    text("ALTER TABLE scan_logs ADD COLUMN user_correction VARCHAR(20)")
                )
    else:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "ALTER TABLE scan_logs ADD COLUMN IF NOT EXISTS user_correction VARCHAR(20)"
                )
            )