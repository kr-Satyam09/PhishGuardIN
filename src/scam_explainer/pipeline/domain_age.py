"""Async RDAP domain-age checker (zero extra dependencies; uses httpx + rdap.org)."""

import logging
import time
from datetime import datetime, timezone

import httpx

from scam_explainer.config import settings

logger = logging.getLogger(__name__)

RDAP_BASE_URL = "https://rdap.org/domain"
_CACHE_TTL_SECONDS = 24 * 3600  # 24 hours


def parse_rdap_registration_date(payload: dict) -> datetime | None:
    """Extracts the UTC registration datetime from an RFC 9083 RDAP JSON response."""
    events = payload.get("events")
    if not isinstance(events, list):
        return None

    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        if action in {"registration", "created"}:
            raw_date = event.get("eventDate")
            if not isinstance(raw_date, str) or not raw_date.strip():
                continue
            cleaned = raw_date.strip().replace("Z", "+00:00")
            try:
                dt = datetime.fromisoformat(cleaned)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except ValueError:
                continue
    return None


def compute_domain_age_days(
    reg_date: datetime,
    now: datetime | None = None,
) -> int:
    current = now or datetime.now(timezone.utc)
    delta = current - reg_date
    return max(0, delta.days)


class DomainAgeChecker:
    """Queries public RDAP registries via rdap.org with an in-memory TTL cache."""

    def __init__(self, timeout: float = 3.5, enabled: bool = True) -> None:
        self.timeout = timeout
        self.enabled = enabled
        self._cache: dict[str, tuple[float, int | None]] = {}

    async def get_age_days(self, registered_domain: str) -> int | None:
        """Returns domain age in days, or None if disabled, unsupported, or timed out."""
        if (
            not self.enabled
            or not settings.enable_rdap_lookup
            or not registered_domain
            or "." not in registered_domain
        ):
            return None

        domain = registered_domain.strip().lower()
        now_mono = time.monotonic()
        cached = self._cache.get(domain)
        if cached is not None and (now_mono - cached[0]) < _CACHE_TTL_SECONDS:
            return cached[1]

        age_days: int | None = None
        try:
            async with httpx.AsyncClient(
                follow_redirects=True,
                timeout=self.timeout,
                headers={"Accept": "application/rdap+json, application/json"},
            ) as client:
                resp = await client.get(f"{RDAP_BASE_URL}/{domain}")
                if resp.status_code == 200:
                    reg_dt = parse_rdap_registration_date(resp.json())
                    if reg_dt is not None:
                        age_days = compute_domain_age_days(reg_dt)
                        logger.info("RDAP domain age for %s: %d days", domain, age_days)
                elif resp.status_code == 429:
                    logger.warning("RDAP rate-limited on %s; skipping cache", domain)
                    return None
        except Exception as exc:
            logger.debug("RDAP lookup skipped for %s: %r", domain, exc)
            return None

        self._cache[domain] = (now_mono, age_days)
        return age_days