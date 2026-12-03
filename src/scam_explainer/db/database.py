from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from scam_explainer.config import settings


class Base(DeclarativeBase):
    pass


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    from scam_explainer.db import models  # noqa: F401

    Base.metadata.create_all(bind=engine)

    # Safe auto-migration for existing SQLite databases (preserves prior rows)
    if settings.database_url.startswith("sqlite"):
        with engine.begin() as conn:
            cols = {row[1] for row in conn.execute(text("PRAGMA table_info(scan_logs)")).fetchall()}
            if "user_correction" not in cols:
                conn.execute(text("ALTER TABLE scan_logs ADD COLUMN user_correction VARCHAR(20)"))