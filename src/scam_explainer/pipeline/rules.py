import json
import re
from pathlib import Path

import httpx
import tldextract

from scam_explainer.config import settings
from scam_explainer.schemas import RuleCheckResult, ScamCategory
from scam_explainer.pipeline.domain_age import DomainAgeChecker

_URL_REGEX = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
_BARE_DOMAIN_REGEX = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|in|co\.in|gov\.in|org\.in|nic\.in|sbi|xyz|top|click|online|site)\b",
    re.IGNORECASE,
)


class DeterministicRuleEngine:
    def __init__(self, blocklist_path: Path | None = None) -> None:
        path = blocklist_path or settings.blocklist_path
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        self.suspicious_tlds: set[str] = set(data["suspicious_tlds"])
        self.shortener_domains: set[str] = set(data["shortener_domains"])
        self.official_allowlist: set[str] = set(data["official_allowlist_domains"])
        self.official_gov_suffixes: set[str] = set(data["official_gov_suffixes"])
        self.official_brand_domains: dict[str, list[str]] = data["official_brand_domains"]
        self.brand_display_names: dict[str, str] = data["brand_display_names"]
        self.safe_branch_phrases: list[str] = data["safe_branch_phrases"]
        self.legit_disclaimers: list[str] = data["legit_security_disclaimers"]
        self.promotional_keywords: list[str] = data["promotional_keywords"]
        self.category_keywords: dict[str, list[str]] = data["category_keywords"]
        self.urgency_triggers: list[str] = data["urgency_triggers"]
        self.callback_triggers: list[str] = data["callback_triggers"]
        self.domain_age = DomainAgeChecker()

    async def _expand_url(self, raw_url: str) -> str:
        url = raw_url if raw_url.lower().startswith("http") else f"https://{raw_url}"
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=4.0) as client:
                resp = await client.head(url)
                return str(resp.url)
        except Exception:
            return url

    async def evaluate(self,sanitized_text: str,expand_links: bool = True,
                       check_domain_age: bool = True,) -> RuleCheckResult:
        lower_text = sanitized_text.lower()
        flags: list[str] = []
        trust_signals: list[str] = []
        expanded_urls: list[str] = []
        official_domains: list[str] = []
        suspicious_domains: list[str] = []
        score = 0.0
        trust_discount = 0.0

        # 1. Extract URLs (including bare domains like jio.com/offers or sbi-kyc.xyz)
        raw_urls = _URL_REGEX.findall(sanitized_text)
        if not raw_urls:
            raw_urls = _BARE_DOMAIN_REGEX.findall(sanitized_text)

        has_url = len(raw_urls) > 0
        has_phone = "[REDACTED_PHONE]" in sanitized_text
        has_bad_url = False

        for raw_url in raw_urls:
            ext_raw = tldextract.extract(raw_url)
            raw_domain = f"{ext_raw.domain}.{ext_raw.suffix}".lower()

            target_url = raw_url
            url_is_bad = False

            if raw_domain in self.shortener_domains:
                flags.append("shortened_url")
                score += 0.28
                url_is_bad = True
                if expand_links:
                    target_url = await self._expand_url(raw_url)

            expanded_urls.append(target_url)

            ext = tldextract.extract(target_url)
            registered_domain = f"{ext.domain}.{ext.suffix}".lower()
            full_host = f"{ext.subdomain}.{registered_domain}".lstrip(".").lower()

            if ".apk" in target_url.lower():
                flags.append("apk_download")
                score += 0.60
                url_is_bad = True
                suspicious_domains.append(registered_domain)

            if ext.suffix.lower() in self.suspicious_tlds:
                flags.append("suspicious_tld")
                score += 0.45
                url_is_bad = True
                suspicious_domains.append(registered_domain)

            for brand, official_list in self.official_brand_domains.items():
                if brand in full_host and registered_domain not in official_list:
                    flags.append("brand_spoofing")
                    score += 0.55
                    url_is_bad = True
                    suspicious_domains.append(registered_domain)
                    break

            is_official = (
                registered_domain in self.official_allowlist
                or ext.suffix.lower() in self.official_gov_suffixes
            )

            if check_domain_age and not is_official and registered_domain:
                age_days = await self.domain_age.get_age_days(registered_domain)
                if age_days is not None:
                    if age_days < 30:
                        flags.append("newly_registered_domain")
                        score += 0.50
                        url_is_bad = True
                        suspicious_domains.append(registered_domain)
                    elif age_days < 90:
                        flags.append("young_domain")
                        score += 0.25
                        url_is_bad = True
                        suspicious_domains.append(registered_domain)
                        
            if url_is_bad:
                has_bad_url = True
            elif is_official:
                official_domains.append(registered_domain)

        # 2. Personal Callback Number + Call Prompt
        if has_phone and any(k in lower_text for k in self.callback_triggers):
            flags.append("personal_callback_phone")
            score += 0.40

        # 3. Urgency Pressure Signals
        if any(trigger in lower_text for trigger in self.urgency_triggers):
            flags.append("urgency_pressure")
            score += 0.20

        # 4. Detect Mentioned Brand (for dynamic explanations)
        detected_brand: str | None = None
        for key, display_name in self.brand_display_names.items():
            if key in lower_text:
                detected_brand = display_name
                break

        # 5. Legitimate Trust Signals (reduce false positives safely)
        is_safe_branch = (
            any(phrase in lower_text for phrase in self.safe_branch_phrases)
            and not has_url
            and not has_phone
        )
        if is_safe_branch:
            trust_signals.append("safe_branch_visit")
            trust_discount += 0.55

        if has_url and official_domains and not has_bad_url and not has_phone:
            trust_signals.append("official_domain_only")
            trust_discount += 0.50

        if (
            any(phrase in lower_text for phrase in self.legit_disclaimers)
            and not has_bad_url
            and not has_phone
        ):
            trust_signals.append("legit_security_disclaimer")
            trust_discount += 0.40

        # 5b. UPI QR Payment Detection (scanning a UPI QR ALWAYS sends money, never receives it)
        if "[QR_UPI_PAYMENT]" in sanitized_text:
            flags.append("upi_qr_payment")
            receive_lure_words = (
                "receive", "cashback", "refund", "prize", "won", "reward",
                "credit", "claim", "paise milenge", "कैशबैक", "रिफंड", "इनाम", "वापस",
            )
            if any(w in lower_text for w in receive_lure_words):
                flags.append("upi_qr_receive_scam")
                score += 0.80
            elif (
                not has_bad_url
                and "personal_callback_phone" not in flags
                and "urgency_pressure" not in flags
            ):
                trust_signals.append("standard_upi_qr")
                trust_discount += 0.45

        # 6. Category Detection (strictly separates real promos from subscription/UPI scams)
        best_category: ScamCategory | None = None
        best_hits = 0
        for cat_name, keywords in self.category_keywords.items():
            hits = sum(1 for kw in keywords if kw in lower_text)
            if hits > best_hits:
                best_hits = hits
                best_category = ScamCategory(cat_name)

        is_promo_like = any(kw in lower_text for kw in self.promotional_keywords)

        if best_hits >= 1 and best_category is not None:
            if (
                best_category == ScamCategory.SUBSCRIPTION_OFFER_SCAM
                and "official_domain_only" in trust_signals
            ):
                best_category = ScamCategory.PROMOTIONAL
            elif best_category == ScamCategory.BANK_KYC and is_safe_branch:
                best_category = ScamCategory.SAFE
            else:
                flags.append(f"keyword_{best_category.value}")
                if best_category in {
                    ScamCategory.DIGITAL_ARREST,
                    ScamCategory.UPI_LOTTERY,
                    ScamCategory.UTILITY_THREAT,
                }:
                    score += min(0.65, 0.35 * best_hits)
                else:
                    score += min(0.50, 0.25 * best_hits)

        # Free data / subscription + risky link or callback = subscription_offer_scam (NOT upi_lottery)
        if is_promo_like and (has_bad_url or "personal_callback_phone" in flags):
            if best_category in {None, ScamCategory.GENERIC_SCAM, ScamCategory.UPI_LOTTERY}:
                best_category = ScamCategory.SUBSCRIPTION_OFFER_SCAM
            score += 0.20

        if "official_domain_only" in trust_signals and is_promo_like and not has_bad_url:
            best_category = ScamCategory.PROMOTIONAL

        if "upi_qr_receive_scam" in flags:
            best_category = ScamCategory.UPI_LOTTERY

        net_score = max(0.0, min(1.0, score - trust_discount))
        return RuleCheckResult(
            risk_score=round(net_score, 4),
            trust_discount=round(min(trust_discount, 0.65), 4),
            flags=list(dict.fromkeys(flags)),
            trust_signals=trust_signals,
            expanded_urls=expanded_urls,
            official_domains=list(dict.fromkeys(official_domains)),
            suspicious_domains=list(dict.fromkeys(suspicious_domains)),
            has_url=has_url,
            has_phone=has_phone,
            is_promo_like=is_promo_like,
            detected_brand=detected_brand,
            suspected_category=best_category,
        )