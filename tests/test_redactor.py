"""Unit tests for Guardrail MCP redaction behaviour."""

from __future__ import annotations

import json

import pytest

from guardrail_mcp.redactor import (
    GuardrailInputTooLong,
    assess_exposure,
    count_credential_hits,
    redact_all,
    redact_credentials,
    redact_personal_data,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
OPENAI_KEY = "sk-example12345678"
BEARER = "Bearer abc123.def456.ghi789"
PASSWORD = "password=hunter2"
EMAIL = "test@example.com"
PHONE = "+1-555-123-4567"
IPV4 = "192.0.2.10"

CREDENTIAL_FIXTURES = (AWS_KEY, OPENAI_KEY, BEARER, "hunter2")
PII_FIXTURES = (EMAIL, PHONE, IPV4)


def test_redact_credentials_removes_raw_values() -> None:
    text = f"{AWS_KEY} {OPENAI_KEY} {BEARER} {PASSWORD}"
    output = redact_credentials(text)

    assert output.count("<credential>") == 4
    for raw in CREDENTIAL_FIXTURES:
        assert raw not in output


def test_redact_personal_data_removes_raw_values() -> None:
    output = redact_personal_data(f"mail {EMAIL} phone {PHONE} host {IPV4}")

    assert output.count("<pii>") == 3
    for raw in PII_FIXTURES:
        assert raw not in output


def test_redact_all_removes_both_categories() -> None:
    text = f"{AWS_KEY} {EMAIL} {PHONE} {IPV4}"
    output = redact_all(text)

    for raw in (*CREDENTIAL_FIXTURES, *PII_FIXTURES):
        assert raw not in output
    assert "<credential>" in output
    assert "<pii>" in output


def test_dry_run_returns_original_and_redacted() -> None:
    credential_run = redact_credentials(f"key={AWS_KEY}", dry_run=True)
    assert credential_run["original"] == f"key={AWS_KEY}"
    assert AWS_KEY not in credential_run["redacted"]
    assert credential_run["changed"] is True
    assert credential_run["hits"] == 1

    pii_run = redact_personal_data(f"mail={EMAIL}", dry_run=True)
    assert pii_run["original"] == f"mail={EMAIL}"
    assert EMAIL not in pii_run["redacted"]
    assert pii_run["changed"] is True

    combined = redact_all(f"key={AWS_KEY} mail={EMAIL}", dry_run=True)
    assert combined["original"] == f"key={AWS_KEY} mail={EMAIL}"
    assert AWS_KEY not in combined["redacted"]
    assert EMAIL not in combined["redacted"]
    assert combined["credential_hits"] == 1
    assert combined["pii_hits"] == 1


def test_non_matching_text_is_unchanged() -> None:
    text = "The quarterly report is ready for review."
    assert redact_all(text) == text
    assert redact_all(text, dry_run=True)["changed"] is False


def test_phone_pattern_requires_separators() -> None:
    assert redact_personal_data("reference 1234567890") == "reference 1234567890"
    assert redact_personal_data("call +44 20 7946 0958") == "call <pii>"


def test_ipv4_pattern_rejects_out_of_range_octets() -> None:
    assert redact_personal_data("version 999.1.1.1") == "version 999.1.1.1"
    assert redact_personal_data("host 192.0.2.10") == "host <pii>"


def test_max_length_guard_rejects_oversized_input(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GUARDRAIL_MAX_LENGTH", "12")

    with pytest.raises(GuardrailInputTooLong, match="GUARDRAIL_MAX_LENGTH"):
        redact_all("x" * 13)

    with pytest.raises(GuardrailInputTooLong, match="GUARDRAIL_MAX_LENGTH"):
        assess_exposure("x" * 13)


def test_max_length_guard_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GUARDRAIL_MAX_LENGTH", "0")
    text = "x" * 50
    assert redact_all(text) == text


def test_invalid_max_length_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GUARDRAIL_MAX_LENGTH", "many")
    with pytest.raises(ValueError, match="GUARDRAIL_MAX_LENGTH"):
        redact_all("text")


def test_extra_patterns_from_inline_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "GUARDRAIL_PATTERNS",
        json.dumps(
            {
                "credentials": [r"\bACME-[A-Z0-9]{8}\b"],
                "pii": [r"\bEMP-\d{6}\b"],
            }
        ),
    )

    text = "token ACME-AB12CD34 employee EMP-123456"
    output = redact_all(text)

    assert "ACME-AB12CD34" not in output
    assert "EMP-123456" not in output
    assert output.count("<credential>") == 1
    assert output.count("<pii>") == 1


def test_extra_patterns_from_json_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    pattern_file = tmp_path / "patterns.json"
    pattern_file.write_text(
        json.dumps(
            [
                {
                    "name": "ticket",
                    "category": "pii",
                    "pattern": r"\bTCK-\d{5}\b",
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GUARDRAIL_PATTERNS", str(pattern_file))

    assert redact_personal_data("ticket TCK-12345") == "ticket <pii>"


def test_invalid_extra_pattern_json_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GUARDRAIL_PATTERNS", "{not json")
    with pytest.raises(ValueError, match="GUARDRAIL_PATTERNS"):
        redact_all("text")


def test_unknown_extra_pattern_category_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GUARDRAIL_PATTERNS", json.dumps({"other": [r"x"]}))
    with pytest.raises(ValueError, match="category"):
        redact_all("text")


def test_assess_exposure_returns_structured_summary() -> None:
    text = f"{AWS_KEY} {EMAIL} {PHONE} {IPV4}"
    summary = assess_exposure(text)

    assert summary == {
        "risk": "high",
        "total_findings": 4,
        "counts": {
            "credentials": 1,
            "email_addresses": 1,
            "phone_numbers": 1,
            "ipv4_addresses": 1,
            "custom_pii": 0,
        },
    }
    serialized = json.dumps(summary)
    for raw in (*CREDENTIAL_FIXTURES, *PII_FIXTURES):
        assert raw not in serialized


def test_assess_exposure_risk_levels() -> None:
    assert assess_exposure("nothing here")["risk"] == "none"
    assert assess_exposure(f"mail {EMAIL}")["risk"] == "medium"
    assert assess_exposure(f"key {AWS_KEY}")["risk"] == "high"


def test_count_credential_hits_does_not_return_values() -> None:
    assert count_credential_hits(f"{AWS_KEY} {OPENAI_KEY}") == 2
    assert count_credential_hits("plain text") == 0
