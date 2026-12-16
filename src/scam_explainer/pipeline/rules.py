import json
import re
from pathlib import Path

import httpx
import tldextract

from scam_explainer.config import settings
from scam_explainer.pipeline.domain_age import DomainAgeChecker
from scam_explainer.schemas import RuleCheckResult, ScamCategory

_URL_REGEX = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
_BARE_DOMAIN_REGEX = re.compile(
    r"(?<![/@\w])(?:[a-z0-9-]+\.)+"
    r"(?:com|in|co\.in|gov\.in|org\.in|nic\.in|sbi|xyz|top|click|online|site|"
    r"ly|io|co|me|gy|gg|ltd|net|org|info|biz|app|shop|store|live|pro|vip|icu|link|invalid|dev)"
    r"(?:/[^\s<>\"'\)\]]*)?",
    re.IGNORECASE,
)
_PHONE_FALLBACK_REGEX = re.compile(
    r"(?<!\d)(?:\+91[\s\-]?)?(?:[6-9]\d{4}[\s\-]?\d{5}|[6-9]\d{2}[\s\-]?\d{3}[\s\-]?\d{4})(?!\d)"
)
_DYNAMIC_URGENCY_REGEX = re.compile(
    r"\b(?:(?:within|in)\s+(?:\d+|an?|one|two)\s*(?:min|mins|minute|minutes|hr|hrs|hour|hours)|"
    r"expires?\s+in\s+\d+\s*(?:min|mins|minute|minutes|hr|hrs|hour|hours)|"
    r"today\s+at\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?|right\s+now)\b",
    re.IGNORECASE,
)
_QR_MENTION_REGEX = re.compile(
    r"\b(?:scan\s+(?:the\s+|this\s+)?(?:attached\s+|below\s+|this\s+)?qr|qr\s*code)\b",
    re.IGNORECASE,
)
_ENTER_PIN_REGEX = re.compile(
    r"\b(?:enter|type|input|put|share)\s+(?:your\s+)?(?:upi\s+)?(?:m?pin)\b|\bupi\s+pin\b",
    re.IGNORECASE,
)
_ACCOUNT_SUSPEND_REGEX = re.compile(
    r"\b(?:net\s*banking|account|bank|card|upi|kyc|pan)\b.{0,50}"
    r"\b(?:suspend\w*|block\w*|deactivat\w*|freez\w*|frozen|terminat\w*|restrict\w*|hold)\b",
    re.IGNORECASE,
)
_JOB_CONTEXT_REGEX = re.compile(
    r"\b(?:job|jobs|hiring|shortlisted|interview|vacancy|careers|associate|analyst|"
    r"remote\s+assistants?|part[\s\-]*time|work\s+from\s+home|offer\s+letter|onboarding|recruitment)\b",
    re.IGNORECASE,
)
_JOB_FEE_REGEX = re.compile(
    r"\b(?:(?:background\s+)?verification\s+(?:fee|deposit|charge)|"
    r"(?:security|registration|training|interview|onboarding|processing)\s+(?:fee|deposit|charge)|"
    r"refundable\s+(?:deposit|fee)|100%\s*refundable|interview\s+pass)\b",
    re.IGNORECASE,
)
_ONLINE_TASK_SCAM_REGEX = re.compile(
    r"\b(?:subscribe\s+to\s+youtube|like\s+youtube\s+videos?|rate\s+google\s+maps|"
    r"google\s+maps\s+(?:review|rating)|per\s+task|prepaid\s+task|telegram\s+task|"
    r"hotel\s+review\s+job|zero\s+investment)\b",
    re.IGNORECASE,
)
_ARREST_AUTHORITY_REGEX = re.compile(
    r"\b(?:digital\s+arrest|arrest\s+warrant|non[\s\-]*bailable|avoid\s+arrest|"
    r"cbi\s+officer|cyber\s+(?:cell|officer|crime)|enforcement\s+directorate|"
    r"narcotics\s+bureau|trai\s+final\s+warning|fir\s+(?:has\s+been\s+)?(?:filed|registered))\b",
    re.IGNORECASE,
)
_COERCIVE_CHANNEL_REGEX = re.compile(
    r"\b(?:skype\s+id|skype\s+verification|whatsapp\s+video\s+call|video\s+call|"
    r"record\s+your\s+statement|deactivated\s+in\s+\d+|fake\s+passports?|mdma|"
    r"money\s+laundering|rbi\s+safe\s+account|seized\s+at)\b",
    re.IGNORECASE,
)
_GOV_CHALLAN_REGEX = re.compile(
    r"\b(?:e[\s\-]*challan|traffic\s+challan|parivahan|rto\.?morth|morth|vehicle\s+[a-z]{2}\d{2}[a-z]{1,2}\d{4})\b",
    re.IGNORECASE,
)
_TRAILING_URL_PUNCT = ".,;:!?)']}\"'"

_FREE_HOSTING_DOMAINS = {
    "vercel.app", "netlify.app", "pages.dev", "web.app", "firebaseapp.com",
    "blogspot.com", "workers.dev", "ngrok-free.app", "ngrok.io",
    "replit.app", "glitch.me", "weebly.com", "wixsite.com", "000webhostapp.com",
}
_PHISHING_PATH_TOKENS = (
    "/register", "/login", "/signin", "/verify", "/claim", "/update", "/kyc", "/reward", "/redeem",
)
_URL_LURE_TOKENS = (
    "free", "claim", "reward", "secure", "verify", "prize", "trip", "bonus",
    "kyc", "refund", "gift", "cashback", "winner", "lottery", "update", "loan", "onboard", "challan",
)
_GIVEAWAY_PHRASES = (
    "free trip", "free dubai", "first free", "claim your free", "register now on this link",
    "claim your prize", "claim your reward", "won a free", "free iphone", "free gift card",
)
_RECEIVE_LURE_WORDS = (
    "receive", "cashback", "refund", "prize", "won", "reward", "voucher",
    "credit", "credited", "claim", "release", "released", "to your account",
    "into your account", "army account", "business army",
    "paise milenge", "कैशबैक", "रिफंड", "इनाम", "वापस",
)
_QR_FEE_LURE_WORDS = (
    "pay", "fee", "redelivery", "customs", "charge", "challan", "update", "penalty", "fine",
)


def _normalize_url_text(text: str) -> str:
    """Rejoins URLs broken by stray spaces before hyphens, slashes, or query params."""
    normalized = text
    for _ in range(3):
        updated = re.sub(
            r"((?:https?://|www\.)\S+)\s+([-/?&]\S+)",
            r"\1\2",
            normalized,
            flags=re.IGNORECASE,
        )
        if updated == normalized:
            break
        normalized = updated
    return normalized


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
        self.loan_lure_keywords: list[str] = data.get("loan_lure_keywords", [])
        self.overseas_job_destinations: list[str] = data.get("overseas_job_destinations", [])
        self.overseas_job_roles: list[str] = data.get("overseas_job_roles", [])
        self.trafficking_red_flags: list[str] = data.get("trafficking_red_flags", [])
        self.category_keywords: dict[str, list[str]] = data["category_keywords"]
        self.urgency_triggers: list[str] = data["urgency_triggers"]
        self.callback_triggers: list[str] = data["callback_triggers"]
        self.domain_age = DomainAgeChecker()

    async def _expand_url(self, raw_url: str) -> str:
        url = raw_url if raw_url.lower().startswith("http") else f"https://{raw_url}"
        headers = {"User-Agent": "Mozilla/5.0 (compatible; PhishGuardIN/1.0)"}
        try:
            async with httpx.AsyncClient(
                follow_redirects=True, timeout=4.0, headers=headers
            ) as client:
                resp = await client.head(url)
                if resp.status_code in {403, 405, 400}:
                    async with client.stream("GET", url) as get_resp:
                        return str(get_resp.url)
                return str(resp.url)
        except Exception:
            return url

    def _detect_primary_brand(self, lower_text: str) -> str | None:
        """Picks the earliest whole-word brand mention (prevents JioHotstar beating Kotak)."""
        best_pos: int | None = None
        best_len = 0
        best_name: str | None = None

        for key, display_name in self.brand_display_names.items():
            pattern = re.compile(rf"(?<!\w){re.escape(key.lower())}(?!\w)")
            match = pattern.search(lower_text)
            if match is None:
                continue
            pos = match.start()
            if best_pos is None or pos < best_pos or (pos == best_pos and len(key) > best_len):
                best_pos = pos
                best_len = len(key)
                best_name = display_name

        if best_name is not None:
            return best_name

        for key, display_name in self.brand_display_names.items():
            if key.lower() in lower_text:
                return display_name
        return None

    async def evaluate(
        self,
        sanitized_text: str,
        expand_links: bool = True,
        check_domain_age: bool = True,
    ) -> RuleCheckResult:
        normalized_text = _normalize_url_text(sanitized_text)
        lower_text = normalized_text.lower()
        flags: list[str] = []
        trust_signals: list[str] = []
        expanded_urls: list[str] = []
        official_domains: list[str] = []
        suspicious_domains: list[str] = []
        score = 0.0
        trust_discount = 0.0

        # 1. Extract and clean URLs (including bare shorteners like bit.ly/xxx, ct3.io/xxx, hu3.in/xxx)
        extracted_urls: list[str] = []
        for match in _URL_REGEX.findall(normalized_text):
            cleaned = match.rstrip(_TRAILING_URL_PUNCT)
            if cleaned:
                extracted_urls.append(cleaned)

        for match in _BARE_DOMAIN_REGEX.findall(normalized_text):
            cleaned = match.rstrip(_TRAILING_URL_PUNCT)
            if cleaned and not any(cleaned.lower() in u.lower() for u in extracted_urls):
                extracted_urls.append(cleaned)

        raw_urls = list(dict.fromkeys(extracted_urls))
        has_url = len(raw_urls) > 0
        has_phone = (
            "[REDACTED_PHONE]" in sanitized_text
            or bool(_PHONE_FALLBACK_REGEX.search(normalized_text))
        )
        has_bad_url = False

        for raw_url in raw_urls:
            ext_raw = tldextract.extract(raw_url)
            raw_domain = (
                f"{ext_raw.domain}.{ext_raw.suffix}".lower()
                if ext_raw.suffix
                else ext_raw.domain.lower()
            )

            target_url = raw_url
            url_is_bad = False
            is_shortener = raw_domain in self.shortener_domains

            if is_shortener and expand_links:
                target_url = await self._expand_url(raw_url)

            expanded_urls.append(target_url)

            ext = tldextract.extract(target_url)
            registered_domain = (
                f"{ext.domain}.{ext.suffix}".lower()
                if ext.suffix
                else ext.domain.lower()
            )
            full_host = f"{ext.subdomain}.{registered_domain}".lstrip(".").lower()
            target_lower = target_url.lower()

            is_official = (
                registered_domain in self.official_allowlist
                or ext.suffix.lower() in self.official_gov_suffixes
            )

            if is_shortener:
                flags.append("shortened_url")
                if not is_official:
                    score += 0.28
                    url_is_bad = True
                    suspicious_domains.append(registered_domain or raw_domain)
                else:
                    score += 0.05

            if ".apk" in target_lower:
                flags.append("apk_download")
                score += 0.60
                url_is_bad = True
                suspicious_domains.append(registered_domain or raw_domain)

            if ext.suffix.lower() in self.suspicious_tlds:
                flags.append("suspicious_tld")
                score += 0.45
                url_is_bad = True
                suspicious_domains.append(registered_domain or raw_domain)

            if registered_domain in _FREE_HOSTING_DOMAINS or full_host.endswith("sites.google.com"):
                flags.append("free_hosting_url")
                score += 0.40
                url_is_bad = True
                suspicious_domains.append(full_host or registered_domain)

            for brand, official_list in self.official_brand_domains.items():
                if brand in full_host and registered_domain not in official_list:
                    flags.append("brand_spoofing")
                    score += 0.55
                    url_is_bad = True
                    suspicious_domains.append(full_host or registered_domain or raw_domain)
                    break

            # Structural & unencrypted http:// heuristics for non-official URLs
            if not is_official:
                lure_hits_in_host = sum(1 for tok in _URL_LURE_TOKENS if tok in full_host)
                has_phish_path = any(tok in target_lower for tok in _PHISHING_PATH_TOKENS)

                if raw_url.lower().startswith("http://"):
                    if has_phish_path or lure_hits_in_host >= 1:
                        flags.append("insecure_phishing_url")
                        score += 0.35
                    else:
                        flags.append("insecure_http_url")
                        score += 0.15
                    url_is_bad = True
                    suspicious_domains.append(registered_domain or raw_domain)

                if (
                    (full_host.count("-") >= 2 and lure_hits_in_host >= 2)
                    or ext.suffix.lower() == "invalid"
                    or (lure_hits_in_host >= 2 and has_phish_path)
                ):
                    flags.append("suspicious_url_structure")
                    score += 0.45
                    url_is_bad = True
                    suspicious_domains.append(full_host or raw_domain)

            if check_domain_age and not is_official and registered_domain and ext.suffix and ext.suffix.lower() != "invalid":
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

        # 3. Urgency Pressure Signals (keyword list + dynamic time windows)
        if any(trigger in lower_text for trigger in self.urgency_triggers) or bool(
            _DYNAMIC_URGENCY_REGEX.search(lower_text)
        ):
            flags.append("urgency_pressure")
            score += 0.20

        # 3b. Giveaway / Free-Trip Phishing Lure + Non-Official Link
        if has_url and not official_domains and any(p in lower_text for p in _GIVEAWAY_PHRASES):
            flags.append("giveaway_phishing_lure")
            score += 0.35
            has_bad_url = True

        # 3c. Unsolicited Loan / EMI Lure with Unverified Link or Callback
        has_loan_lure = any(kw in lower_text for kw in self.loan_lure_keywords)
        if has_loan_lure and (has_bad_url or (has_url and not official_domains) or has_phone):
            flags.append("unsolicited_loan_lure")
            score += 0.22

        # 3d. Overseas Job & Trafficking Lure Detection (Strict Safety Guardrail)
        has_overseas_dest = any(
            re.search(rf"(?<!\w){re.escape(dest)}(?!\w)", lower_text)
            for dest in self.overseas_job_destinations
        )
        has_job_role = any(
            re.search(rf"(?<!\w){re.escape(role)}(?!\w)", lower_text)
            for role in self.overseas_job_roles
        )
        trafficking_hits = sum(1 for rf in self.trafficking_red_flags if rf in lower_text)

        if has_overseas_dest and has_job_role:
            flags.append("overseas_job_unverified")
            if trafficking_hits >= 1 or has_bad_url or has_phone or "urgency_pressure" in flags:
                flags.append("overseas_job_trafficking_risk")
                score += 0.80
            else:
                score = max(score, 0.55)
        elif trafficking_hits >= 2 and has_job_role:
            flags.append("overseas_job_trafficking_risk")
            score += 0.80

        # 3e. Fake Corporate Job Fee / Deposit & Online Task Job Scams
        has_job_context = bool(_JOB_CONTEXT_REGEX.search(lower_text))
        if has_job_context and bool(_JOB_FEE_REGEX.search(lower_text)):
            flags.append("job_fee_scam")
            score += 0.75

        if bool(_ONLINE_TASK_SCAM_REGEX.search(lower_text)) and (
            has_job_context
            or "earn" in lower_text
            or "telegram" in lower_text
            or "whatsapp" in lower_text
            or "bonus" in lower_text
        ):
            flags.append("online_task_job_scam")
            score += 0.75

        # 3f. Digital Arrest / Police / TRAI / Customs Coercion Threats
        has_arrest_authority = bool(_ARREST_AUTHORITY_REGEX.search(lower_text))
        has_coercive_channel = bool(_COERCIVE_CHANNEL_REGEX.search(lower_text))
        if has_arrest_authority and (has_coercive_channel or has_phone or "urgency_pressure" in flags):
            flags.append("digital_arrest_threat")
            score += 0.80

        # 3g. Fake Government E-Challan / Parivahan Portal
        if bool(_GOV_CHALLAN_REGEX.search(lower_text)) and (
            (has_url and not official_domains) or has_bad_url or has_phone
        ):
            flags.append("fake_gov_challan")
            score += 0.55
            has_bad_url = True

        # 3h. Text-based UPI PIN / QR Receive Trap & QR Fee Lure
        has_receive_lure = any(w in lower_text for w in _RECEIVE_LURE_WORDS)
        has_qr_mention = bool(_QR_MENTION_REGEX.search(lower_text))
        has_enter_pin = bool(_ENTER_PIN_REGEX.search(lower_text))

        if has_enter_pin and (has_receive_lure or has_qr_mention):
            flags.append("upi_pin_receive_scam")
            score += 0.80

        if has_qr_mention:
            if has_receive_lure or has_enter_pin:
                flags.append("upi_qr_receive_scam")
                score += 0.80
            elif any(w in lower_text for w in _QR_FEE_LURE_WORDS):
                flags.append("qr_fee_lure")
                score += 0.45

        # 3i. Account / NetBanking / KYC Suspension Threat
        if bool(_ACCOUNT_SUSPEND_REGEX.search(lower_text)) and not any(
            phrase in lower_text for phrase in self.safe_branch_phrases
        ):
            flags.append("account_suspension_threat")
            score += 0.35

        # 4. Detect Mentioned Brand (earliest whole-word match)
        detected_brand = self._detect_primary_brand(lower_text)

        # 5. Legitimate Trust Signals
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

        # 5b. Decoded UPI QR Payment Detection (from image scans)
        if "[QR_UPI_PAYMENT]" in sanitized_text:
            flags.append("upi_qr_payment")
            if has_receive_lure:
                flags.append("upi_qr_receive_scam")
                score += 0.80
            elif (
                not has_bad_url
                and "personal_callback_phone" not in flags
                and "urgency_pressure" not in flags
            ):
                trust_signals.append("standard_upi_qr")
                trust_discount += 0.45

        # 6. Category Detection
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
            elif best_category == ScamCategory.LOAN_SCAM and "official_domain_only" in trust_signals:
                best_category = ScamCategory.PROMOTIONAL
            else:
                flags.append(f"keyword_{best_category.value}")
                if best_category in {
                    ScamCategory.DIGITAL_ARREST,
                    ScamCategory.UPI_LOTTERY,
                    ScamCategory.UTILITY_THREAT,
                    ScamCategory.JOB_TRAFFICKING_SCAM,
                }:
                    score += min(0.65, 0.35 * best_hits)
                else:
                    score += min(0.50, 0.25 * best_hits)

        if "digital_arrest_threat" in flags:
            best_category = ScamCategory.DIGITAL_ARREST
        elif "overseas_job_trafficking_risk" in flags or "overseas_job_unverified" in flags:
            best_category = ScamCategory.JOB_TRAFFICKING_SCAM
        elif "job_fee_scam" in flags or "online_task_job_scam" in flags:
            best_category = ScamCategory.JOB_SCAM
        elif "upi_pin_receive_scam" in flags or "upi_qr_receive_scam" in flags:
            best_category = ScamCategory.UPI_LOTTERY
        elif "fake_gov_challan" in flags:
            best_category = ScamCategory.GENERIC_SCAM
        elif "account_suspension_threat" in flags and best_category in {
            None, ScamCategory.SAFE, ScamCategory.PROMOTIONAL, ScamCategory.GENERIC_SCAM
        }:
            best_category = ScamCategory.BANK_KYC
        elif "unsolicited_loan_lure" in flags and best_category in {
            None, ScamCategory.SAFE, ScamCategory.PROMOTIONAL, ScamCategory.GENERIC_SCAM
        }:
            best_category = ScamCategory.LOAN_SCAM
        elif "giveaway_phishing_lure" in flags and best_category in {
            None, ScamCategory.SAFE, ScamCategory.PROMOTIONAL
        }:
            best_category = ScamCategory.UPI_LOTTERY

        if is_promo_like and (has_bad_url or "personal_callback_phone" in flags):
            if best_category in {None, ScamCategory.GENERIC_SCAM, ScamCategory.UPI_LOTTERY}:
                best_category = ScamCategory.SUBSCRIPTION_OFFER_SCAM
            score += 0.20

        if "official_domain_only" in trust_signals and is_promo_like and not has_bad_url:
            best_category = ScamCategory.PROMOTIONAL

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