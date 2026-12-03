import re
from scam_explainer.schemas import RedactionResult

_PII_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("upi", re.compile(r"\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}\b"), "[REDACTED_UPI]"),
    ("pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[REDACTED_PAN]"),
    ("aadhaar", re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b"), "[REDACTED_AADHAAR]"),
    ("account_or_card", re.compile(r"\b(?:\d[\s-]?){13,16}\b"), "[REDACTED_ACCT]"),
    ("phone", re.compile(r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{9}(?!\d)"), "[REDACTED_PHONE]"),
]


def scrub_pii(text: str) -> RedactionResult:
    """Redacts Indian personal identifiers before logging or model inference."""
    sanitized = text
    counts: dict[str, int] = {}

    for label, pattern, placeholder in _PII_PATTERNS:
        sanitized, n = pattern.subn(placeholder, sanitized)
        if n > 0:
            counts[label] = n

    return RedactionResult(sanitized_text=sanitized, redacted_counts=counts)
