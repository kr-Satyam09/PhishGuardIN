"""Heuristic + telecom metadata + community-reported phone checker (/checknumber)."""

import hashlib
import logging
import re
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from scam_explainer.db.database import SessionLocal, init_db
from scam_explainer.db.models import PhoneReport, PhoneReportVote

logger = logging.getLogger(__name__)

OFFICIAL_HELPLINES = {
    "1930": "National Cyber Crime Helpline (Official)",
    "112": "National Emergency Helpline (Official)",
    "100": "Police Emergency Helpline (Official)",
    "1098": "Child Helpline India (24/7 Youth & Minor Protection)",
    "181": "Women Helpline India (24/7 Emergency Support)",
    "1909": "TRAI DND / Spam Reporting Helpline (Official)",
    "14440": "RBI Sachet / Cyber Fraud Info",
    "1800113090": "MEA Pravasi Bharatiya Sahayata Kendra (Overseas Job / Agent Verification Helpline)",
}

HIGH_RISK_COUNTRY_CODES = {
    "+92": "Pakistan (+92) — frequently used in fake KBC, police, and WhatsApp scams targeting India",
    "+855": "Cambodia (+855) — major hotspot for digital-arrest and task-scam call centers",
    "+856": "Laos (+856) — major hotspot for cyber-scam and fake overseas job compounds",
    "+84": "Vietnam (+84) — frequently linked to international task/investment scam calls",
    "+95": "Myanmar (+95) — frequently linked to cyber-scam call centers",
    "+60": "Malaysia (+60) — often used in fake WhatsApp/customs scams",
    "+62": "Indonesia (+62) — often used in fake WhatsApp job/lottery scams",
    "+234": "Nigeria (+234) — high-risk international scam prefix",
    "+1": "US/Canada (+1) — commonly used via virtual VoIP numbers to spoof Indian authorities",
    "+44": "UK (+44) — commonly used via virtual VoIP numbers to spoof Indian authorities",
}

_LINE_TYPE_LABELS = {
    0: "Fixed Line",
    1: "Mobile",
    2: "Fixed Line or Mobile",
    3: "Toll-Free",
    4: "Premium Rate",
    6: "VoIP / Virtual Number",
    7: "Personal Number",
}


class PhoneCheckResult(BaseModel):
    normalized: str
    risk_badge: str
    verdict: str
    advice: str
    flags: list[str] = Field(default_factory=list)
    carrier_info: str | None = None
    region_info: str | None = None
    line_type: str | None = None
    community_reports: int = 0
    can_report: bool = False


def hash_value(raw: str) -> str:
    return hashlib.sha256(raw.strip().encode("utf-8")).hexdigest()


def get_community_report_count(normalized_number: str) -> int:
    """Fetches hashed community spam report count from Neon/SQLite safely."""
    try:
        init_db()
        num_hash = hash_value(normalized_number)
        with SessionLocal() as session:
            row = session.get(PhoneReport, num_hash)
            return int(row.report_count) if row else 0
    except Exception as exc:
        logger.warning("Could not fetch community phone reports: %r", exc)
        return 0


def record_phone_report(normalized_number: str, telegram_user_id: int) -> tuple[bool, int]:
    """Records one anonymized spam report per user per number. Returns (counted_new, total_count)."""
    init_db()
    num_hash = hash_value(normalized_number)
    user_hash = hash_value(f"tg:{telegram_user_id}")
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        existing_vote = session.get(PhoneReportVote, (num_hash, user_hash))
        report = session.get(PhoneReport, num_hash)

        if existing_vote is not None:
            return False, int(report.report_count) if report else 1

        session.add(PhoneReportVote(number_hash=num_hash, user_hash=user_hash, created_at=now))
        if report is None:
            report = PhoneReport(number_hash=num_hash, report_count=1, last_reported_at=now)
            session.add(report)
            new_count = 1
        else:
            report.report_count = int(report.report_count) + 1
            report.last_reported_at = now
            new_count = int(report.report_count)

        session.commit()
        return True, new_count


def _lookup_telecom_metadata(number_for_parse: str) -> tuple[str | None, str | None, str | None]:
    """Offline lookup of (original_carrier, region, line_type) via Google's phonenumbers library."""
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, number_type

        parsed = phonenumbers.parse(number_for_parse, "IN")
        if not phonenumbers.is_possible_number(parsed):
            return None, None, None

        carrier_name = (carrier.name_for_number(parsed, "en") or "").strip() or None
        region_name = (geocoder.description_for_number(parsed, "en") or "").strip() or None
        ntype_code = int(number_type(parsed))
        line_label = _LINE_TYPE_LABELS.get(ntype_code)
        return carrier_name, region_name, line_label
    except Exception:
        return None, None, None


def check_phone_number(raw_input: str) -> PhoneCheckResult:
    cleaned = re.sub(r"[\s\-\(\)\.]", "", raw_input.strip())
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]

    digits_only = re.sub(r"\D", "", cleaned)
    if not digits_only:
        return PhoneCheckResult(
            normalized=raw_input.strip(),
            risk_badge="🟡 INVALID INPUT",
            verdict="Please provide a valid phone number, e.g. /checknumber +85512345678 or /checknumber 9876543210.",
            advice="Include the country code (like +92 or +855) if the call came from abroad.",
        )

    # 1. Official Indian helplines
    if digits_only in OFFICIAL_HELPLINES:
        return PhoneCheckResult(
            normalized=digits_only,
            risk_badge="🟢 OFFICIAL HELPLINE",
            verdict=f"{digits_only} is an official Indian helpline: {OFFICIAL_HELPLINES[digits_only]}.",
            advice="This is a verified public helpline number.",
            flags=["official_helpline"],
            can_report=False,
        )

    # 2. International / VoIP prefixes (non-+91)
    if cleaned.startswith("+") and not cleaned.startswith("+91"):
        carrier_name, region_name, line_label = _lookup_telecom_metadata(cleaned)
        reports = get_community_report_count(cleaned)

        for code, desc in sorted(HIGH_RISK_COUNTRY_CODES.items(), key=lambda x: -len(x[0])):
            if cleaned.startswith(code):
                return PhoneCheckResult(
                    normalized=cleaned,
                    risk_badge="🔴 HIGH RISK (International / VoIP Prefix)",
                    verdict=f"This number starts with {desc}.",
                    advice=(
                        "Indian police, CBI, TRAI, customs, and Indian banks NEVER call from foreign or VoIP numbers. "
                        "Do not answer or share OTP/money; block and report on Sanchar Saathi (Chakshu)."
                    ),
                    flags=["high_risk_international_prefix"],
                    carrier_info=carrier_name,
                    region_info=region_name,
                    line_type=line_label,
                    community_reports=reports,
                    can_report=True,
                )

        badge = (
            "🔴 HIGH RISK (Community Reported International Number)"
            if reports >= 3
            else "🟡 CAUTION (International Number)"
        )
        return PhoneCheckResult(
            normalized=cleaned,
            risk_badge=badge,
            verdict="This is an international number (outside +91 India).",
            advice=(
                "If this caller claimed to be Indian Police, CBI, Customs, TRAI, or your bank, it is a scam. "
                "Verify with family before calling back and report suspicious calls on Chakshu."
            ),
            flags=["international_prefix"],
            carrier_info=carrier_name,
            region_info=region_name,
            line_type=line_label,
            community_reports=reports,
            can_report=True,
        )

    # Strip +91 or leading 0 for Indian numbers
    local_num = digits_only
    if cleaned.startswith("+91") and len(digits_only) == 12:
        local_num = digits_only[2:]
    elif len(digits_only) == 12 and digits_only.startswith("91"):
        local_num = digits_only[2:]
    elif len(digits_only) == 11 and digits_only.startswith("0"):
        local_num = digits_only[1:]

    # 3. TRAI 160-series (Official transactional/service calls from RBI/SEBI/banks/govt)
    if local_num.startswith("160") and len(local_num) >= 10:
        return PhoneCheckResult(
            normalized=local_num,
            risk_badge="🟢 OFFICIAL SERVICE SERIES (160)",
            verdict="Numbers starting with 160 are reserved by TRAI for verified service/transactional calls from banks, financial institutions, and government entities.",
            advice="Even on official service calls, never share your OTP, UPI PIN, or CVV.",
            flags=["trai_160_service_series"],
            region_info="India (TRAI 160 Series)",
            line_type="Verified Service Line",
            can_report=False,
        )

    # 4. TRAI 140-series (Registered telemarketers / promotional calls)
    if local_num.startswith("140") and len(local_num) >= 10:
        reports = get_community_report_count(local_num)
        return PhoneCheckResult(
            normalized=local_num,
            risk_badge="🟡 TELEMARKETING SERIES (140)",
            verdict="Numbers starting with 140 are registered Indian promotional/telemarketing lines (loans, credit cards, insurance).",
            advice="Usually commercial spam rather than an emergency. You can safely ignore it or report unwanted calls via 1909.",
            flags=["trai_140_telemarketing"],
            region_info="India (TRAI 140 Telemarketer)",
            line_type="Registered Telemarketer",
            community_reports=reports,
            can_report=True,
        )

    # 5. Standard 10-digit Indian personal mobile number
    if len(local_num) == 10 and local_num[0] in {"6", "7", "8", "9"}:
        normalized_in = f"+91{local_num}"
        carrier_name, region_name, line_label = _lookup_telecom_metadata(normalized_in)
        reports = get_community_report_count(normalized_in)

        if reports >= 3:
            badge = "🔴 HIGH RISK (Community Reported Scam Number)"
            verdict = (
                f"This personal Indian mobile number (+91) has been reported {reports} times "
                f"by PhishGuardIN users as suspected spam/scam."
            )
        else:
            badge = "🟡 PERSONAL INDIAN MOBILE NUMBER"
            verdict = "This is a regular 10-digit Indian mobile number (+91), not an official bank or police helpline."

        return PhoneCheckResult(
            normalized=normalized_in,
            risk_badge=badge,
            verdict=verdict,
            advice=(
                "Real banks, electricity boards, CBI, and police do NOT demand KYC updates, bill payments, or digital-arrest "
                "transfers from personal mobile numbers. Forward a voice note or recording of what they said to check for scam scripts!"
            ),
            flags=["personal_indian_mobile"] + (["community_reported"] if reports >= 3 else []),
            carrier_info=carrier_name,
            region_info=region_name or "India",
            line_type=line_label or "Mobile",
            community_reports=reports,
            can_report=True,
        )

    carrier_name, region_name, line_label = _lookup_telecom_metadata(cleaned)
    reports = get_community_report_count(cleaned)
    return PhoneCheckResult(
        normalized=cleaned,
        risk_badge="🟡 UNVERIFIED NUMBER FORMAT",
        verdict="This number does not match a standard 10-digit Indian mobile or official 160-series service number.",
        advice="Do not trust urgent threats or money demands from unknown numbers. Report suspicious calls on Sanchar Saathi (Chakshu).",
        flags=["unverified_format"],
        carrier_info=carrier_name,
        region_info=region_name,
        line_type=line_label,
        community_reports=reports,
        can_report=True,
    )