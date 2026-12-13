"""Database analytics (PostgreSQL + SQLite), owner /stats formatter, and family-share alerts."""

import sqlite3
import statistics
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_

from scam_explainer.db.database import SessionLocal, init_db
from scam_explainer.db.models import ScanLog


class BotStats(BaseModel):
    total_scans: int = 0
    high_risk_count: int = 0
    medium_risk_count: int = 0
    low_risk_count: int = 0
    median_latency_ms: float | None = None
    helpful_votes: int = 0
    unhelpful_votes: int = 0
    helpful_rate_pct: float | None = None
    corrections_count: int = 0
    top_categories: list[tuple[str, int]] = Field(default_factory=list)
    input_breakdown: dict[str, int] = Field(default_factory=dict)


def _get_table_columns(conn: sqlite3.Connection, table: str = "scan_logs") -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(row[1]) for row in rows}


def _pick_column(columns: set[str], candidates: tuple[str, ...]) -> str | None:
    for col in candidates:
        if col in columns:
            return col
    return None


def _compute_stats_sqlalchemy() -> BotStats:
    """Computes operational and active-learning metrics via SQLAlchemy (Postgres or SQLite)."""
    init_db()
    with SessionLocal() as session:
        total_scans = int(session.query(func.count(ScanLog.id)).scalar() or 0)
        if total_scans == 0:
            return BotStats()

        stats = BotStats(total_scans=total_scans)

        risk_rows = (
            session.query(ScanLog.risk_level, func.count(ScanLog.id))
            .group_by(ScanLog.risk_level)
            .all()
        )
        for raw_level, cnt in risk_rows:
            level = (raw_level or "").strip().upper()
            if level == "HIGH":
                stats.high_risk_count += int(cnt)
            elif level == "MEDIUM":
                stats.medium_risk_count += int(cnt)
            elif level == "LOW":
                stats.low_risk_count += int(cnt)

        lat_rows = (
            session.query(ScanLog.latency_ms)
            .filter(ScanLog.latency_ms.is_not(None))
            .all()
        )
        latencies = [float(r[0]) for r in lat_rows if float(r[0]) >= 0]
        if latencies:
            stats.median_latency_ms = round(statistics.median(latencies), 1)

        helpful = int(
            session.query(func.count(ScanLog.id))
            .filter(ScanLog.user_helpful.is_(True))
            .scalar()
            or 0
        )
        unhelpful = int(
            session.query(func.count(ScanLog.id))
            .filter(ScanLog.user_helpful.is_(False))
            .scalar()
            or 0
        )
        stats.helpful_votes = helpful
        stats.unhelpful_votes = unhelpful
        total_votes = helpful + unhelpful
        if total_votes > 0:
            stats.helpful_rate_pct = round((helpful / total_votes) * 100.0, 1)

        stats.corrections_count = int(
            session.query(func.count(ScanLog.id))
            .filter(
                ScanLog.user_correction.is_not(None),
                func.trim(ScanLog.user_correction) != "",
            )
            .scalar()
            or 0
        )

        cat_rows = (
            session.query(ScanLog.category, func.count(ScanLog.id).label("c"))
            .filter(
                ScanLog.category.is_not(None),
                func.lower(ScanLog.category).notin_(["safe", "promotional", ""]),
            )
            .group_by(ScanLog.category)
            .order_by(func.count(ScanLog.id).desc())
            .limit(5)
            .all()
        )
        stats.top_categories = [(str(cat), int(cnt)) for cat, cnt in cat_rows]

        in_rows = (
            session.query(ScanLog.input_type, func.count(ScanLog.id))
            .group_by(ScanLog.input_type)
            .all()
        )
        breakdown: dict[str, int] = {}
        for raw_in, cnt in in_rows:
            key = (raw_in or "unknown").strip() or "unknown"
            breakdown[key] = breakdown.get(key, 0) + int(cnt)
        stats.input_breakdown = breakdown

    return stats


def compute_bot_stats(db_path: Path | str | None = None) -> BotStats:
    """Computes operational metrics from the active SQLAlchemy DB (or an explicit SQLite file)."""
    if db_path is None:
        return _compute_stats_sqlalchemy()

    path = Path(db_path)
    if not path.exists():
        return BotStats()

    with sqlite3.connect(path) as conn:
        columns = _get_table_columns(conn, "scan_logs")
        if not columns:
            return BotStats()

        total_scans = int(conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0])
        if total_scans == 0:
            return BotStats()

        stats = BotStats(total_scans=total_scans)

        risk_col = _pick_column(columns, ("risk_level", "level"))
        if risk_col:
            for level, cnt in conn.execute(
                f"SELECT UPPER(COALESCE({risk_col}, '')), COUNT(*) FROM scan_logs GROUP BY UPPER(COALESCE({risk_col}, ''))"
            ):
                if level == "HIGH":
                    stats.high_risk_count = int(cnt)
                elif level == "MEDIUM":
                    stats.medium_risk_count = int(cnt)
                elif level == "LOW":
                    stats.low_risk_count = int(cnt)

        lat_col = _pick_column(columns, ("latency_ms", "processing_ms", "duration_ms"))
        if lat_col:
            latencies = [
                float(r[0])
                for r in conn.execute(f"SELECT {lat_col} FROM scan_logs WHERE {lat_col} IS NOT NULL")
                if float(r[0]) >= 0
            ]
            if latencies:
                stats.median_latency_ms = round(statistics.median(latencies), 1)

        fb_col = _pick_column(columns, ("user_helpful", "helpful"))
        if fb_col:
            helpful = int(
                conn.execute(f"SELECT COUNT(*) FROM scan_logs WHERE {fb_col} = 1").fetchone()[0]
            )
            unhelpful = int(
                conn.execute(f"SELECT COUNT(*) FROM scan_logs WHERE {fb_col} = 0").fetchone()[0]
            )
            stats.helpful_votes = helpful
            stats.unhelpful_votes = unhelpful
            total_votes = helpful + unhelpful
            if total_votes > 0:
                stats.helpful_rate_pct = round((helpful / total_votes) * 100.0, 1)

        corr_col = _pick_column(columns, ("user_correction", "correction"))
        if corr_col:
            stats.corrections_count = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM scan_logs WHERE {corr_col} IS NOT NULL AND TRIM({corr_col}) != ''"
                ).fetchone()[0]
            )

        cat_col = _pick_column(columns, ("category", "predicted_category", "scam_category"))
        if cat_col:
            rows = conn.execute(
                f"""
                SELECT {cat_col}, COUNT(*) AS c
                FROM scan_logs
                WHERE {cat_col} IS NOT NULL
                  AND LOWER({cat_col}) NOT IN ('safe', 'promotional', '')
                GROUP BY {cat_col}
                ORDER BY c DESC
                LIMIT 5
                """
            ).fetchall()
            stats.top_categories = [(str(cat), int(cnt)) for cat, cnt in rows]

        in_col = _pick_column(columns, ("input_type", "modality"))
        if in_col:
            rows = conn.execute(
                f"SELECT COALESCE({in_col}, 'unknown'), COUNT(*) FROM scan_logs GROUP BY COALESCE({in_col}, 'unknown')"
            ).fetchall()
            stats.input_breakdown = {str(k): int(v) for k, v in rows}

    return stats


def format_stats_message(stats: BotStats) -> str:
    """Formats BotStats into a clean plain-text Telegram message for the bot owner."""
    if stats.total_scans == 0:
        return "📊 PhishGuardIN Stats\n\nNo scans logged yet."

    lat_str = f"{stats.median_latency_ms:.0f} ms" if stats.median_latency_ms is not None else "N/A"
    total_votes = stats.helpful_votes + stats.unhelpful_votes
    if stats.helpful_rate_pct is not None:
        fb_str = f"{stats.helpful_rate_pct:.1f}% helpful ({stats.helpful_votes} 👍 / {stats.unhelpful_votes} 👎)"
    else:
        fb_str = "No feedback votes yet"

    lines = [
        "📊 PhishGuardIN Bot Analytics",
        f"Total Scans: {stats.total_scans}",
        f"Risk Breakdown: 🔴 {stats.high_risk_count} High | 🟡 {stats.medium_risk_count} Medium | 🟢 {stats.low_risk_count} Low",
        f"Median Latency: {lat_str}",
        f"User Feedback ({total_votes} votes): {fb_str}",
        f"Active-Learning Corrections Logged: {stats.corrections_count}",
    ]

    if stats.input_breakdown:
        mod_parts = [f"{k}: {v}" for k, v in sorted(stats.input_breakdown.items())]
        lines.append("Inputs: " + " | ".join(mod_parts))

    if stats.top_categories:
        lines.append("")
        lines.append("Top Detected Scam Types:")
        for idx, (cat, cnt) in enumerate(stats.top_categories, start=1):
            lines.append(f"{idx}. {cat} ({cnt})")

    return "\n".join(lines)


def build_family_share_warning(
    explanation_local: str,
    explanation_en: str | None = None,
    lang: str = "en",
) -> str:
    """Builds a clean, jargon-free warning block ready to forward to family groups."""
    is_hindi = lang == "hi"
    header = "⚠️ परिवार के लिए साइबर सुरक्षा चेतावनी ⚠️" if is_hindi else "⚠️ Family Cyber Safety Alert ⚠️"
    footer = (
        "🚫 किसी भी अनजान लिंक पर क्लिक न करें और न ही OTP, UPI PIN या पैसे भेजें।\n"
        "📞 साइबर ठगी होने पर तुरंत 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।\n"
        "— @PhishGuardINBot द्वारा जांचा गया"
        if is_hindi
        else (
            "🚫 Do NOT click unknown links or share OTP, UPI PIN, or money.\n"
            "📞 If targeted or defrauded, call National Cyber Helpline 1930 or report at cybercrime.gov.in.\n"
            "— Verified with @PhishGuardINBot"
        )
    )

    body_parts = [explanation_local.strip()]
    if (
        lang != "en"
        and explanation_en
        and explanation_en.strip()
        and explanation_en.strip() != explanation_local.strip()
    ):
        body_parts.append(explanation_en.strip())

    return f"{header}\n\n" + "\n\n".join(body_parts) + f"\n\n{footer}"


def _fetch_corrections_sqlalchemy() -> list[dict[str, Any]]:
    init_db()
    with SessionLocal() as session:
        rows = (
            session.query(ScanLog)
            .filter(
                or_(
                    ScanLog.user_helpful.is_(False),
                    and_(
                        ScanLog.user_correction.is_not(None),
                        func.trim(ScanLog.user_correction) != "",
                    ),
                )
            )
            .order_by(ScanLog.id.desc())
            .all()
        )
        exported: list[dict[str, Any]] = []
        for row in rows:
            corr_val = (row.user_correction or "").strip()
            exported.append(
                {
                    "scan_id": row.id,
                    "timestamp": row.created_at.isoformat() if row.created_at else "",
                    "input_type": row.input_type or "",
                    "predicted_risk_level": row.risk_level or "",
                    "predicted_risk_score": row.final_score,
                    "predicted_category": row.category or "",
                    "flags_json": row.flags_json or "[]",
                    "model_name": row.model_name or "",
                    "user_helpful": row.user_helpful,
                    "user_correction": corr_val,
                    "suggested_label": "safe" if corr_val.lower() == "safe" else "",
                }
            )
        return exported


def fetch_correction_rows(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Extracts user-flagged corrections (👎) from scan_logs (zero-text-retention metadata)."""
    if db_path is None:
        return _fetch_corrections_sqlalchemy()

    path = Path(db_path)
    if not path.exists():
        return []

    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        columns = _get_table_columns(conn, "scan_logs")
        if not columns:
            return []

        fb_col = _pick_column(columns, ("user_helpful", "helpful"))
        corr_col = _pick_column(columns, ("user_correction", "correction"))
        cat_col = _pick_column(columns, ("category", "predicted_category", "scam_category"))
        risk_col = _pick_column(columns, ("risk_level", "level"))
        score_col = _pick_column(columns, ("final_score", "risk_score", "score"))
        flags_col = _pick_column(columns, ("flags_json", "flags"))
        model_col = _pick_column(columns, ("model_name",))
        in_col = _pick_column(columns, ("input_type", "modality"))
        ts_col = _pick_column(columns, ("created_at", "timestamp"))

        where_clauses: list[str] = []
        if fb_col:
            where_clauses.append(f"{fb_col} = 0")
        if corr_col:
            where_clauses.append(f"({corr_col} IS NOT NULL AND TRIM({corr_col}) != '')")
        if not where_clauses:
            return []

        query = f"SELECT * FROM scan_logs WHERE {' OR '.join(where_clauses)} ORDER BY id DESC"
        rows = conn.execute(query).fetchall()

        exported: list[dict[str, Any]] = []
        for row in rows:
            corr_val = str(row[corr_col] or "").strip() if corr_col else ""
            exported.append(
                {
                    "scan_id": row["id"] if "id" in columns else "",
                    "timestamp": row[ts_col] if ts_col else "",
                    "input_type": row[in_col] if in_col else "",
                    "predicted_risk_level": row[risk_col] if risk_col else "",
                    "predicted_risk_score": row[score_col] if score_col else "",
                    "predicted_category": row[cat_col] if cat_col else "",
                    "flags_json": row[flags_col] if flags_col else "",
                    "model_name": row[model_col] if model_col else "",
                    "user_helpful": row[fb_col] if fb_col else "",
                    "user_correction": corr_val,
                    "suggested_label": "safe" if corr_val.lower() == "safe" else "",
                }
            )
        return exported