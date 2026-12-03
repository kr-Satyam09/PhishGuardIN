"""Heuristic phone number risk checker for Indian scam calls (/checknumber)."""

import re
from pydantic import BaseModel, Field

OFFICIAL_HELPLINES = {
    "1930": "National Cyber Crime Helpline (Official)",
    "112": "National Emergency Helpline (Official)",
    "100": "Police Emergency Helpline (Official)",
    "1909": "TRAI DND / Spam Reporting Helpline (Official)",
    "14440": "RBI Sachet / Cyber Fraud Info",
}

HIGH_RISK_COUNTRY_CODES = {
    "+92": "Pakistan (+92) — frequently used in fake KBC, police, and WhatsApp scams targeting India",
    "+855": "Cambodia (+855) — major hotspot for digital-arrest and task-scam call centers",
    "+84": "Vietnam (+84) — frequently linked to international task/investment scam calls",
    "+95": "Myanmar (+95) — frequently linked to cyber-scam call centers",
    "+60": "Malaysia (+60) — often used in fake WhatsApp/customs scams",
    "+62": "Indonesia (+62) — often used in fake WhatsApp job/lottery scams",
    "+234": "Nigeria (+234) — high-risk international scam prefix",
    "+1": "US/Canada (+1) — commonly used via virtual VoIP numbers to spoof Indian authorities",
    "+44": "UK (+44) — commonly used via virtual VoIP numbers to spoof Indian authorities",
}


class PhoneCheckResult(BaseModel):
    normalized: str
    risk_badge: str
    verdict: str
    advice: str
    flags: list[str] = Field(default_factory=list)


def check_phone_number(raw_input: str) -> PhoneCheckResult:
    cleaned = re.sub(r"[\s\-\(\)\.]", "", raw_input.strip())
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]

    digits_only = re.sub(r"\D", "", cleaned)
    if not digits_only:
        return PhoneCheckResult(
            normalized=raw_input.strip(),
            risk_badge="🟡 INVALID INPUT",
            verdict="Please provide a valid phone number, e.g. /checknumber +923001234567 or /checknumber 9876543210.",
            advice="Include the country code (like +92 or +1) if the call came from abroad.",
        )

    # 1. Official Indian short helplines
    if digits_only in OFFICIAL_HELPLINES:
        return PhoneCheckResult(
            normalized=digits_only,
            risk_badge="🟢 OFFICIAL HELPLINE",
            verdict=f"{digits_only} is an official Indian helpline: {OFFICIAL_HELPLINES[digits_only]}.",
            advice="This is a verified public helpline number.",
            flags=["official_helpline"],
        )

    # 2. International / VoIP prefixes (non-+91)
    if cleaned.startswith("+") and not cleaned.startswith("+91"):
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
                )
        return PhoneCheckResult(
            normalized=cleaned,
            risk_badge="🟡 CAUTION (International Number)",
            verdict="This is an international number (outside +91 India).",
            advice=(
                "If this caller claimed to be Indian Police, CBI, Customs, TRAI, or your bank, it is a scam. "
                "Verify with family before calling back and report suspicious calls on Chakshu."
            ),
            flags=["international_prefix"],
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
        )

    # 4. TRAI 140-series (Registered telemarketers / promotional calls)
    if local_num.startswith("140") and len(local_num) >= 10:
        return PhoneCheckResult(
            normalized=local_num,
            risk_badge="🟡 TELEMARKETING SERIES (140)",
            verdict="Numbers starting with 140 are registered Indian promotional/telemarketing lines (loans, credit cards, insurance).",
            advice="Usually commercial spam rather than an emergency. You can safely ignore it or report unwanted calls via 1909.",
            flags=["trai_140_telemarketing"],
        )

    # 5. Standard 10-digit Indian personal mobile number
    if len(local_num) == 10 and local_num[0] in {"6", "7", "8", "9"}:
        return PhoneCheckResult(
            normalized=f"+91{local_num}",
            risk_badge="🟡 PERSONAL INDIAN MOBILE NUMBER",
            verdict="This is a regular 10-digit Indian mobile number (+91), not an official bank or police helpline.",
            advice=(
                "Real banks, electricity boards, CBI, and police do NOT demand KYC updates, bill payments, or digital-arrest "
                "transfers from personal mobile numbers. Forward a voice note or recording of what they said to check for scam scripts!"
            ),
            flags=["personal_indian_mobile"],
        )

    return PhoneCheckResult(
        normalized=cleaned,
        risk_badge="🟡 UNVERIFIED NUMBER FORMAT",
        verdict="This number does not match a standard 10-digit Indian mobile or official 160-series service number.",
        advice="Do not trust urgent threats or money demands from unknown numbers. Report suspicious calls on Sanchar Saathi (Chakshu).",
        flags=["unverified_format"],
    )