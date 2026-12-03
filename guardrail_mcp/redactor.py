"""Core redaction and exposure-assessment logic for Guardrail MCP."""

from __future__ import annotations

import os
from typing import Any

from guardrail_mcp.patterns import (
    BASE_PII_PATTERNS,
    CREDENTIAL_TOKEN,
    EMAIL_RE,
    IPV4_RE,
    PHONE_RE,
    PII_TOKEN,
    credential_patterns,
    extra_patterns,
    pii_patterns,
)

DEFAULT_MAX_LENGTH = 20_000


class GuardrailConfigError(ValueError):
    """Raised when a Guardrail environment variable is invalid."""


class GuardrailInputTooLong(ValueError):
    """Raised when input exceeds the configured maximum length."""


def configured_max_length() -> int | None:
    """Return the active length limit, or ``None`` when the guard is disabled."""
    raw = os.getenv("GUARDRAIL_MAX_LENGTH")
    if raw is None or not raw.strip():
        return DEFAULT_MAX_LENGTH

    try:
        value = int(raw)
    except ValueError as exc:
        raise GuardrailConfigError(
            "GUARDRAIL_MAX_LENGTH must be a non-negative integer."
        ) from exc
    if value < 0:
        raise GuardrailConfigError(
            "GUARDRAIL_MAX_LENGTH must be a non-negative integer."
        )
    return value or None


def _enforce_input_length(text: str) -> None:
    limit = configured_max_length()
    if limit is not None and len(text) > limit:
        raise GuardrailInputTooLong(
            f"Input length {len(text)} exceeds GUARDRAIL_MAX_LENGTH={limit}."
        )


def _apply_patterns(
    text: str,
    patterns: tuple[tuple[str, Any], ...],
    replacement: str,
) -> tuple[str, int]:
    hits = 0
    for _name, pattern in patterns:
        text, count = pattern.subn(replacement, text)
        hits += count
    return text, hits


def _redact_credentials(text: str) -> str:
    """Replace credential-like values in ``text`` with ``<credential>``."""
    return _apply_patterns(text, credential_patterns(), CREDENTIAL_TOKEN)[0]


def count_credential_hits(text: str) -> int:
    """Count credential matches without returning any matched value."""
    return _apply_patterns(text, credential_patterns(), CREDENTIAL_TOKEN)[1]


def _redact_personal_data(text: str) -> str:
    """Replace personal-data values in ``text`` with ``<pii>``."""
    return _apply_patterns(text, pii_patterns(), PII_TOKEN)[0]


def count_pii_hits(text: str) -> int:
    """Count built-in and configured personal-data matches."""
    return sum(len(pattern.findall(text)) for _name, pattern in pii_patterns())


def redact_credentials(
    text: str,
    dry_run: bool = False,
) -> str | dict[str, Any]:
    """Redact API keys, tokens, and named credentials from ``text``.

    Args:
        text: Untrusted text to inspect.
        dry_run: When true, return both the original and redacted text plus a
            match count instead of only the redacted text. The original text is
            sensitive, so use this only for local audit work.
    """
    _enforce_input_length(text)
    redacted, hits = _apply_patterns(text, credential_patterns(), CREDENTIAL_TOKEN)
    if dry_run:
        return {
            "original": text,
            "redacted": redacted,
            "changed": redacted != text,
            "hits": hits,
        }
    return redacted


def redact_personal_data(
    text: str,
    dry_run: bool = False,
) -> str | dict[str, Any]:
    """Redact e-mail addresses, phone numbers, and IPv4 addresses from ``text``.

    Args:
        text: Untrusted text to inspect.
        dry_run: When true, return both the original and redacted text plus a
            match count instead of only the redacted text. The original text is
            sensitive, so use this only for local audit work.
    """
    _enforce_input_length(text)
    redacted, hits = _apply_patterns(text, pii_patterns(), PII_TOKEN)
    if dry_run:
        return {
            "original": text,
            "redacted": redacted,
            "changed": redacted != text,
            "hits": hits,
        }
    return redacted


def redact_all(
    text: str,
    dry_run: bool = False,
) -> str | dict[str, Any]:
    """Redact credentials and personal data in a single pass.

    Args:
        text: Untrusted text to inspect.
        dry_run: When true, return both the original and redacted text plus
            per-category match counts instead of only the redacted text.
    """
    _enforce_input_length(text)
    without_credentials, credential_hits = _apply_patterns(
        text, credential_patterns(), CREDENTIAL_TOKEN
    )
    redacted, pii_hits = _apply_patterns(
        without_credentials, pii_patterns(), PII_TOKEN
    )
    if dry_run:
        return {
            "original": text,
            "redacted": redacted,
            "changed": redacted != text,
            "credential_hits": credential_hits,
            "pii_hits": pii_hits,
        }
    return redacted


def assess_exposure(text: str) -> dict[str, Any]:
    """Return a JSON-serialisable risk summary without echoing matched values.

    The result contains only counts and a coarse risk level, so it is safe to
    log or forward to a dashboard. It never includes the original text.
    """
    _enforce_input_length(text)

    credentials = count_credential_hits(text)
    emails = len(EMAIL_RE.findall(text))
    phones = len(PHONE_RE.findall(text))
    ipv4 = len(IPV4_RE.findall(text))
    custom_pii = sum(
        len(pattern.findall(text))
        for category, _name, pattern in extra_patterns()
        if category == "pii"
    )
    personal = emails + phones + ipv4 + custom_pii
    total = credentials + personal

    if credentials:
        risk = "high"
    elif personal:
        risk = "medium"
    else:
        risk = "none"

    return {
        "risk": risk,
        "total_findings": total,
        "counts": {
            "credentials": credentials,
            "email_addresses": emails,
            "phone_numbers": phones,
            "ipv4_addresses": ipv4,
            "custom_pii": custom_pii,
        },
    }


__all__ = [
    "DEFAULT_MAX_LENGTH",
    "GuardrailConfigError",
    "GuardrailInputTooLong",
    "assess_exposure",
    "configured_max_length",
    "count_credential_hits",
    "count_pii_hits",
    "redact_all",
    "redact_credentials",
    "redact_personal_data",
]
