from datetime import datetime, timezone
import pytest

from scam_explainer.pipeline.domain_age import (
    compute_domain_age_days,
    parse_rdap_registration_date,
)
from scam_explainer.pipeline.explainer import PlainLanguageExplainer
from scam_explainer.pipeline.privacy import scrub_pii
from scam_explainer.pipeline.rules import DeterministicRuleEngine
from scam_explainer.schemas import ClassifierResult, RiskLevel, ScamCategory


def test_parses_rdap_registration_date_and_age() -> None:
    payload = {
        "ldhName": "fake-bank-help.com",
        "events": [
            {"eventAction": "last changed", "eventDate": "2026-12-01T12:00:00Z"},
            {"eventAction": "registration", "eventDate": "2026-11-25T00:00:00Z"},
        ],
    }
    reg_dt = parse_rdap_registration_date(payload)
    assert reg_dt is not None
    age = compute_domain_age_days(reg_dt, now=datetime(2026, 12, 3, 0, 0, tzinfo=timezone.utc))
    assert age == 8


@pytest.mark.asyncio
async def test_newly_registered_com_domain_is_flagged_high_risk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = DeterministicRuleEngine()
    explainer = PlainLanguageExplainer()

    async def _fake_age(_domain: str) -> int | None:
        return 5

    monkeypatch.setattr(rules.domain_age, "get_age_days", _fake_age)

    msg = "Important alert: verify your reward claim today at https://india-reward-portal.com/claim"
    scrubbed = scrub_pii(msg).sanitized_text
    rule_res = await rules.evaluate(scrubbed, expand_links=False, check_domain_age=True)

    ml_res = ClassifierResult(
        scam_probability=0.55,
        predicted_category=ScamCategory.GENERIC_SCAM,
        model_name="test",
    )
    level, score, _, hi_text, en_text, _ = await explainer.build(
        scrubbed, rule_res, ml_res, lang="hi"
    )

    assert "newly_registered_domain" in rule_res.flags
    assert "india-reward-portal.com" in rule_res.suspicious_domains
    assert level == RiskLevel.HIGH
    assert score >= 0.70
    assert "india-reward-portal.com" in en_text
    assert "हाल ही में बनाया गया" in hi_text


@pytest.mark.asyncio
async def test_official_allowlist_domain_skips_rdap_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = DeterministicRuleEngine()
    called = False

    async def _should_not_be_called(_domain: str) -> int | None:
        nonlocal called
        called = True
        return 1

    monkeypatch.setattr(rules.domain_age, "get_age_days", _should_not_be_called)

    msg = "Check official Jio recharge offers at https://www.jio.com/en-in/offers"
    rule_res = await rules.evaluate(msg, expand_links=False, check_domain_age=True)

    assert called is False
    assert "newly_registered_domain" not in rule_res.flags
    assert "official_domain_only" in rule_res.trust_signals