from scam_explainer.pipeline.guardrails import (
    SlidingWindowRateLimiter,
    format_rate_limit_message,
    validate_audio_limits,
    validate_image_size,
    validate_text_input,
)


def test_rate_limiter_enforces_per_user_sliding_window() -> None:
    now = [100.0]
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60, clock=lambda: now[0])

    # First 3 requests pass for user 1
    assert limiter.check(1).allowed is True
    assert limiter.check(1).allowed is True
    r3 = limiter.check(1)
    assert r3.allowed is True
    assert r3.remaining == 0

    # 4th request is blocked with 60s wait
    r4 = limiter.check(1)
    assert r4.allowed is False
    assert r4.retry_after_seconds == 60

    # User 2 has an independent bucket
    assert limiter.check(2).allowed is True

    # Halfway through the window -> still blocked, ~30s remaining
    now[0] = 130.0
    r5 = limiter.check(1)
    assert r5.allowed is False
    assert r5.retry_after_seconds == 30

    # After window expires -> allowed again
    now[0] = 160.1
    assert limiter.check(1).allowed is True


def test_text_length_guardrail() -> None:
    assert validate_text_input("Normal message", max_chars=4000) is None
    err = validate_text_input("x" * 4001, max_chars=4000)
    assert err is not None
    assert "too long" in err


def test_image_size_guardrail() -> None:
    assert validate_image_size(None, max_mb=10.0) is None
    assert validate_image_size(2 * 1024 * 1024, max_mb=10.0) is None
    err = validate_image_size(12 * 1024 * 1024, max_mb=10.0)
    assert err is not None
    assert "too large" in err


def test_audio_duration_and_size_guardrails() -> None:
    assert validate_audio_limits(90, 3 * 1024 * 1024, max_duration_seconds=180, max_mb=10.0) is None

    dur_err = validate_audio_limits(240, 2 * 1024 * 1024, max_duration_seconds=180, max_mb=10.0)
    assert dur_err is not None
    assert "too long" in dur_err

    size_err = validate_audio_limits(45, 15 * 1024 * 1024, max_duration_seconds=180, max_mb=10.0)
    assert size_err is not None
    assert "too large" in size_err


def test_rate_limit_message_format() -> None:
    msg = format_rate_limit_message(retry_after_seconds=25, max_requests=5, window_seconds=60)
    assert "5 scans per 60s" in msg
    assert "25 seconds" in msg