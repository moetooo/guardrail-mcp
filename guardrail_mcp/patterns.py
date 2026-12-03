"""Regular expressions and configurable pattern loading for Guardrail MCP.

The built-in expressions target a small, deliberately conservative set of
credential and personal-data shapes. Extra expressions can be supplied at
runtime through the ``GUARDRAIL_PATTERNS`` environment variable, either as
inline JSON or as a path to a JSON file.
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

CREDENTIAL_TOKEN = "<credential>"
PII_TOKEN = "<pii>"

# Personal data ---------------------------------------------------------------
# The e-mail expression requires a dotted domain and a 2-63 character TLD.
EMAIL_RE = re.compile(
    r"(?i)(?<![A-Z0-9._%+-])"
    r"[A-Z0-9._%+-]+@(?:[A-Z0-9-]+\.)+[A-Z]{2,63}"
    r"(?![A-Z0-9.-])"
)

# North American numbers require separators; the international branch requires
# a country code and at least one separator so long numeric IDs are left alone.
PHONE_RE = re.compile(
    r"(?<![\w+])"
    r"(?:"
    r"(?:\+1[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}"
    r"|"
    r"\+\d{1,3}[\s.-](?:\d{1,4}[\s.-]?){2,4}"
    r")"
    r"(?!\d)"
)

# Octets are range-checked so version strings such as 999.1.1.1 do not match.
IPV4_RE = re.compile(
    r"(?<![\w.])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    r"(?![\w.])"
)

# Credentials ----------------------------------------------------------------
_NAMED_SECRET_RE = re.compile(
    r"""(?ix)
    \b(?:api[_-]?key|secret|password|passwd|access[_-]?token|
        refresh[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b
    \s*[:=]\s*
    (?:'[^'\r\n]+'|"[^"\r\n]+"|[^\s,;]+)
    """
)

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)

BASE_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("named_secret", _NAMED_SECRET_RE),
    ("private_key_block", _PRIVATE_KEY_RE),
)

BASE_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", EMAIL_RE),
    ("phone", PHONE_RE),
    ("ipv4", IPV4_RE),
)

_CREDENTIAL_CATEGORIES = {"credential", "credentials", "secret", "secrets"}
_PII_CATEGORIES = {"pii", "personal", "personal_data"}


def _normalise_category(value: Any, default: str = "credential") -> str:
    """Return either ``credential`` or ``pii`` for a user-supplied category."""
    if value is None:
        return default
    text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if text in _CREDENTIAL_CATEGORIES:
        return "credential"
    if text in _PII_CATEGORIES:
        return "pii"
    raise ValueError(
        f"Unknown GUARDRAIL_PATTERNS category {value!r}; "
        "use 'credential' or 'pii'."
    )


def _read_pattern_source(raw: str) -> tuple[str, str]:
    """Resolve ``GUARDRAIL_PATTERNS`` to JSON text plus a human-readable origin."""
    stripped = raw.strip()
    if stripped.startswith(("{", "[")):
        return stripped, "inline JSON"
    candidate = Path(os.path.expandvars(os.path.expanduser(stripped)))
    if not candidate.is_file():
        raise ValueError(
            "GUARDRAIL_PATTERNS must be inline JSON or a path to a JSON file."
        )
    return candidate.read_text(encoding="utf-8"), str(candidate)


def _collect_specs(value: Any, category: str, prefix: str) -> list[tuple[str, str, str]]:
    """Flatten one category value into ``(name, category, expression)`` tuples."""
    specs: list[tuple[str, str, str]] = []
    if isinstance(value, str):
        return [(prefix, category, value)]
    if isinstance(value, dict):
        expression = value.get("pattern", value.get("regex"))
        if not isinstance(expression, str) or not expression:
            raise ValueError(f"Custom pattern {prefix!r} is missing a 'pattern' string.")
        name = str(value.get("name") or prefix)
        return [(name, _normalise_category(value.get("category"), category), expression)]
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            child_prefix = f"{prefix}_{index + 1}"
            if isinstance(item, dict):
                specs.extend(_collect_specs(item, category, child_prefix))
            elif isinstance(item, str):
                specs.append((child_prefix, category, item))
            else:
                raise ValueError(
                    f"Custom pattern {child_prefix!r} must be a string or object."
                )
        return specs
    raise ValueError(f"Custom pattern {prefix!r} must be a string, object, or list.")


def _flatten_payload(payload: Any) -> list[tuple[str, str, str]]:
    if isinstance(payload, list):
        return _collect_specs(payload, "credential", "custom")
    if not isinstance(payload, dict):
        raise ValueError("GUARDRAIL_PATTERNS must contain a JSON object or array.")

    specs: list[tuple[str, str, str]] = []
    if "patterns" in payload:
        specs.extend(_collect_specs(payload["patterns"], "credential", "custom"))

    for key, value in payload.items():
        if key == "patterns":
            continue
        category = _normalise_category(key)
        specs.extend(_collect_specs(value, category, str(key)))
    return specs


@lru_cache(maxsize=16)
def _parse_extra_patterns(raw: str) -> tuple[tuple[str, str, re.Pattern[str]], ...]:
    payload_text, origin = _read_pattern_source(raw)
    try:
        payload = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"GUARDRAIL_PATTERNS is not valid JSON ({origin}): {exc}"
        ) from exc

    compiled: list[tuple[str, str, re.Pattern[str]]] = []
    for name, category, expression in _flatten_payload(payload):
        try:
            pattern = re.compile(expression)
        except re.error as exc:
            raise ValueError(
                f"Invalid regex in GUARDRAIL_PATTERNS for {name!r}: {exc}"
            ) from exc
        compiled.append((category, name, pattern))
    return tuple(compiled)


def extra_patterns() -> tuple[tuple[str, str, re.Pattern[str]], ...]:
    """Return configured ``(category, name, compiled_pattern)`` tuples."""
    raw = os.getenv("GUARDRAIL_PATTERNS", "").strip()
    if not raw:
        return ()
    return _parse_extra_patterns(raw)


def credential_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    extras = tuple(
        (name, pattern)
        for category, name, pattern in extra_patterns()
        if category == "credential"
    )
    return BASE_CREDENTIAL_PATTERNS + extras


def pii_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    extras = tuple(
        (name, pattern)
        for category, name, pattern in extra_patterns()
        if category == "pii"
    )
    return BASE_PII_PATTERNS + extras
