from scam_explainer.pipeline.privacy import scrub_pii


def test_redacts_indian_pii_types() -> None:
    sample = (
        "Call 9876543210 or pay to rahul.sharma@okaxis. "
        "Aadhaar 2345 6789 0123 and PAN ABCDE1234F."
    )
    result = scrub_pii(sample)

    assert "9876543210" not in result.sanitized_text
    assert "rahul.sharma@okaxis" not in result.sanitized_text
    assert "2345 6789 0123" not in result.sanitized_text
    assert "ABCDE1234F" not in result.sanitized_text
    assert "[REDACTED_PHONE]" in result.sanitized_text
    assert "[REDACTED_UPI]" in result.sanitized_text
    assert "[REDACTED_AADHAAR]" in result.sanitized_text
    assert "[REDACTED_PAN]" in result.sanitized_text
