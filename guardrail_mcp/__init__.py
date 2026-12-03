"""Guardrail MCP: local credential and personal-data redaction tools."""

from __future__ import annotations

from guardrail_mcp.redactor import (
    GuardrailConfigError,
    GuardrailInputTooLong,
    assess_exposure,
    count_credential_hits,
    count_pii_hits,
    redact_all,
    redact_credentials,
    redact_personal_data,
)

__version__ = "0.2.0"

__all__ = [
    "GuardrailConfigError",
    "GuardrailInputTooLong",
    "__version__",
    "assess_exposure",
    "count_credential_hits",
    "count_pii_hits",
    "redact_all",
    "redact_credentials",
    "redact_personal_data",
]
