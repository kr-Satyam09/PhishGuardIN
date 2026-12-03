import asyncio
import json
import logging
from pathlib import Path

from scam_explainer.config import settings
from scam_explainer.schemas import (
    ClassifierResult,
    RiskLevel,
    RuleCheckResult,
    ScamCategory,
)

logger = logging.getLogger(__name__)

_CRITICAL_RISK_FLAGS = {
    "apk_download",
    "brand_spoofing",
    "suspicious_tld",
    "shortened_url",
    "personal_callback_phone",
    "upi_qr_receive_scam",
    "newly_registered_domain",
}


class PlainLanguageExplainer:
    """Fuses rules + ML with trust discounts and builds dynamic native-script explanations."""

    def __init__(self, templates_path: Path | None = None) -> None:
        path = templates_path or settings.i18n_templates_path
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        self.languages: dict[str, dict[str, str]] = data["languages"]
        self.badges: dict[str, dict[str, str]] = data["badges"]
        self.topics: dict[str, dict[str, str]] = data["topics"]
        self.templates: dict[str, dict[str, str]] = data["templates"]

    def _compose_dynamic_script(
        self,
        lang: str,
        risk_level: RiskLevel,
        category: ScamCategory,
        rule_result: RuleCheckResult,
    ) -> str:
        t = self.templates.get(lang, self.templates["en"])
        topics_map = self.topics.get(lang, self.topics["en"])

        brand_clause = (
            t["brand_clause"].format(brand=rule_result.detected_brand)
            if rule_result.detected_brand
            else ""
        )
        topic_text = topics_map.get(category.value, topics_map["generic_scam"])

        # 1. Verdict sentence
        if risk_level == RiskLevel.HIGH:
            verdict = t["verdict_high"].format(topic=topic_text, brand_clause=brand_clause)
        elif risk_level == RiskLevel.MEDIUM:
            verdict = t["verdict_medium"].format(topic=topic_text, brand_clause=brand_clause)
        elif category == ScamCategory.PROMOTIONAL:
            verdict = t["verdict_promo"].format(brand_clause=brand_clause)
        else:
            verdict = t["verdict_safe"].format(brand_clause=brand_clause)

        # 2. Evidence-grounded Reason sentence (strictly matches what is ACTUALLY in the message)
        bad_domain = (
            rule_result.suspicious_domains[0]
            if rule_result.suspicious_domains
            else "unknown link"
        )
        good_domain = (
            rule_result.official_domains[0]
            if rule_result.official_domains
            else "official website"
        )

        reasons: list[str] = []
        if risk_level == RiskLevel.LOW:
            if "safe_branch_visit" in rule_result.trust_signals:
                reasons.append(t["reason_branch_visit"])
            elif "official_domain_only" in rule_result.trust_signals:
                reasons.append(t["reason_official_domain"].format(domain=good_domain))
            else:
                reasons.append(t["reason_safe_default"])
        else:
            if "apk_download" in rule_result.flags:
                reasons.append(t["reason_apk"])
            elif "brand_spoofing" in rule_result.flags:
                reasons.append(t["reason_spoof"].format(domain=bad_domain))
            elif "suspicious_tld" in rule_result.flags:
                reasons.append(t["reason_suspicious_tld"].format(domain=bad_domain))
            elif "newly_registered_domain" in rule_result.flags or "young_domain" in rule_result.flags:
                reasons.append(t.get("reason_new_domain", t["reason_spoof"]).format(domain=bad_domain))
            elif "shortened_url" in rule_result.flags:
                reasons.append(t["reason_short_url"])

            if "personal_callback_phone" in rule_result.flags:
                reasons.append(t["reason_callback"])
            elif category == ScamCategory.DIGITAL_ARREST:
                reasons.append(t["reason_digital_arrest"])
            elif (
                category == ScamCategory.UPI_LOTTERY
                or "upi_qr_receive_scam" in rule_result.flags
                or "upi_qr_payment" in rule_result.flags
            ):
                reasons.append(t["reason_upi_pin"])
            elif "urgency_pressure" in rule_result.flags and not reasons:
                reasons.append(t["reason_urgency"])

            if not reasons:
                reasons.append(t["reason_urgency"])

        reason_sentence = reasons[0]

        # 3. Context-Aware Action sentence (never mentions links/phones if absent!)
        if risk_level == RiskLevel.LOW:
            if "safe_branch_visit" in rule_result.trust_signals:
                action = t["action_branch"]
            elif category == ScamCategory.PROMOTIONAL:
                action = t["action_promo"]
            else:
                action = t["action_safe"]
        elif category == ScamCategory.DIGITAL_ARREST:
            action = t["action_digital_arrest"]
        elif rule_result.has_url and rule_result.has_phone:
            action = t["action_link_and_phone"]
        elif rule_result.has_url:
            action = t["action_link_only"]
        elif rule_result.has_phone:
            action = t["action_phone_only"]
        else:
            action = t["action_generic_scam"]

        return f"{verdict} {reason_sentence} {action}"

    async def _optional_gemini_rewrite(
        self,
        lang: str,
        sanitized_text: str,
        risk_level: RiskLevel,
        category: ScamCategory,
        rule_result: RuleCheckResult,
        fallback_script: str,
    ) -> str:
        """Optionally uses Gemini 2.5 Flash if GEMINI_API_KEY is set in .env."""
        if not settings.gemini_api_key:
            return fallback_script

        lang_label = self.languages.get(lang, self.languages["en"])["label"]
        prompt = (
            f"You are a calm safety assistant explaining an SMS/WhatsApp message to an Indian user.\n"
            f"Target language: {lang_label} (MUST use pure native script ONLY—for Hindi use pure Devanagari, "
            f"NEVER Romanized Hinglish).\n"
            f"Verified Risk Level: {risk_level.value}\n"
            f"Verified Category: {category.value}\n"
            f"Detected Flags: {rule_result.flags}\n"
            f"Trust Signals: {rule_result.trust_signals}\n"
            f"Has URL: {rule_result.has_url} | Has Personal Phone: {rule_result.has_phone}\n"
            f"Redacted Message: {sanitized_text}\n\n"
            f"Write EXACTLY 3 short, calm, plain-language sentences (under 45 words total): "
            f"(1) Clear verdict referencing what this specific message claims, "
            f"(2) Why it is risky or safe based ONLY on the flags/trust signals above, "
            f"(3) Exact safe next step (never mention clicking a link if Has URL is False, "
            f"never mention calling a number if Has Personal Phone is False). "
            f"Output ONLY the 3 sentences with no markdown or emojis."
        )

        def _call_sdk() -> str:
            from google import genai

            client = genai.Client(api_key=settings.gemini_api_key)
            resp = client.models.generate_content(
                model=settings.gemini_model,
                contents=prompt,
            )
            return (resp.text or "").strip()

        try:
            generated = await asyncio.wait_for(asyncio.to_thread(_call_sdk), timeout=10.0)
            return generated if len(generated) >= 20 else fallback_script
        except Exception as exc:
            logger.warning("Gemini rewrite skipped (using offline dynamic script): %r", exc)
            return fallback_script

    async def build(
        self,
        sanitized_text: str,
        rule_result: RuleCheckResult,
        ml_result: ClassifierResult,
        lang: str = "en",
    ) -> tuple[RiskLevel, float, ScamCategory, str, str, str]:
        lang = lang if lang in self.languages else "en"

        # Dampen ML score when strong verified trust signals exist (fixes spam-dataset false positives)
        has_critical_flag = any(f in _CRITICAL_RISK_FLAGS for f in rule_result.flags)

        if ml_result.model_name == "untrained_fallback":
            final_score = rule_result.risk_score
        else:
            effective_ml = max(0.0, ml_result.scam_probability - rule_result.trust_discount * 1.1)
            if rule_result.trust_signals and not has_critical_flag:
                final_score = min(0.28, 0.50 * rule_result.risk_score + 0.50 * effective_ml)
            else:
                weighted = 0.55 * rule_result.risk_score + 0.45 * effective_ml
                final_score = max(weighted, rule_result.risk_score * 0.95)

        final_score = round(min(1.0, max(0.0, final_score)), 4)

        if (
            final_score >= 0.68
            or "apk_download" in rule_result.flags
            or "brand_spoofing" in rule_result.flags
            or "upi_qr_receive_scam" in rule_result.flags
            or "newly_registered_domain" in rule_result.flags
        ):
            risk_level = RiskLevel.HIGH
            final_score = max(final_score, 0.75)
            
        elif final_score >= 0.45:
            risk_level = RiskLevel.MEDIUM
        else:
            risk_level = RiskLevel.LOW

        # Pick accurate category (preventing generic/promo messages from defaulting to upi_lottery)
        if risk_level == RiskLevel.LOW:
            if rule_result.is_promo_like and "official_domain_only" in rule_result.trust_signals:
                category = ScamCategory.PROMOTIONAL
            else:
                category = ScamCategory.SAFE
        elif rule_result.suspected_category not in {
            None,
            ScamCategory.SAFE,
            ScamCategory.PROMOTIONAL,
        }:
            category = rule_result.suspected_category
        elif rule_result.is_promo_like:
            category = ScamCategory.SUBSCRIPTION_OFFER_SCAM
        elif ml_result.predicted_category not in {ScamCategory.SAFE, ScamCategory.PROMOTIONAL}:
            category = ml_result.predicted_category
        else:
            category = ScamCategory.GENERIC_SCAM

        badge_key = "PROMOTIONAL" if category == ScamCategory.PROMOTIONAL else risk_level.value
        badge_map = self.badges.get(lang, self.badges["en"])
        badge = badge_map[badge_key]

        local_fallback = self._compose_dynamic_script(lang, risk_level, category, rule_result)
        explanation_en = (
            local_fallback
            if lang == "en"
            else self._compose_dynamic_script("en", risk_level, category, rule_result)
        )
        explanation_local = await self._optional_gemini_rewrite(
            lang=lang,
            sanitized_text=sanitized_text,
            risk_level=risk_level,
            category=category,
            rule_result=rule_result,
            fallback_script=local_fallback,
        )

        return risk_level, final_score, category, explanation_local, explanation_en, badge