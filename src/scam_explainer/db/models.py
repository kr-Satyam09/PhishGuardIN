from datetime import datetime, timezone
from sqlalchemy import BigInteger, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from scam_explainer.db.database import Base


class ScanLog(Base):
    """Stores strictly anonymized scan metrics for evaluation and SQL analytics."""

    __tablename__ = "scan_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    input_type: Mapped[str] = mapped_column(String(20))
    risk_level: Mapped[str] = mapped_column(String(10))
    final_score: Mapped[float] = mapped_column(Float)
    category: Mapped[str] = mapped_column(String(40))
    flags_json: Mapped[str] = mapped_column(Text, default="[]")
    model_name: Mapped[str] = mapped_column(String(60))
    latency_ms: Mapped[int] = mapped_column(Integer)
    user_helpful: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    user_correction: Mapped[str | None] = mapped_column(String(20), nullable=True, default=None)


class UserPreference(Base):
    """Persists each Telegram user's chosen explanation & voice language."""

    __tablename__ = "user_preferences"

    telegram_user_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    language: Mapped[str] = mapped_column(String(10), default="en")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class PhoneReport(Base):
    """Stores privacy-preserving (SHA-256 hashed) community spam/scam report counts."""

    __tablename__ = "phone_reports"

    number_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    report_count: Mapped[int] = mapped_column(Integer, default=0)
    last_reported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )


class PhoneReportVote(Base):
    """Prevents duplicate spam-report votes from the same user (both keys hashed)."""

    __tablename__ = "phone_report_votes"

    number_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )