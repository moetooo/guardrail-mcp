"""End-to-end tests through an in-memory MCP client."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from fastmcp import Client

from guardrail_mcp.server import mcp

EXPECTED_TOOLS = {
    "redact_credentials",
    "redact_personal_data",
    "redact_all",
    "assess_exposure",
}

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
EMAIL = "test@example.com"
PHONE = "+1-555-123-4567"
IPV4 = "192.0.2.10"
SAMPLE = f"key={AWS_KEY} mail={EMAIL} phone={PHONE} host={IPV4}"


async def _list_tool_names() -> set[str]:
    async with Client(mcp) as client:
        tools = await client.list_tools()
        return {tool.name for tool in tools}


async def _call(name: str, arguments: dict[str, Any]) -> Any:
    async with Client(mcp) as client:
        return await client.call_tool(name, arguments)


def test_server_exposes_expected_tools() -> None:
    assert asyncio.run(_list_tool_names()) >= EXPECTED_TOOLS


def test_redact_tools_through_mcp_remove_fixtures() -> None:
    credential_result = asyncio.run(
        _call("redact_credentials", {"text": f"{AWS_KEY} password=hunter2"})
    )
    assert credential_result.is_error is False
    assert isinstance(credential_result.data, str)
    assert AWS_KEY not in credential_result.data
    assert "hunter2" not in credential_result.data
    assert "<credential>" in credential_result.data

    pii_result = asyncio.run(
        _call("redact_personal_data", {"text": f"{EMAIL} {PHONE} {IPV4}"})
    )
    assert pii_result.is_error is False
    for raw in (EMAIL, PHONE, IPV4):
        assert raw not in pii_result.data
    assert pii_result.data.count("<pii>") == 3

    combined = asyncio.run(_call("redact_all", {"text": SAMPLE}))
    assert combined.is_error is False
    for raw in (AWS_KEY, EMAIL, PHONE, IPV4):
        assert raw not in combined.data


def test_dry_run_through_mcp_returns_both_versions() -> None:
    result = asyncio.run(
        _call("redact_credentials", {"text": f"key={AWS_KEY}", "dry_run": True})
    )
    assert result.is_error is False
    assert result.data["original"] == f"key={AWS_KEY}"
    assert result.data["redacted"] == "key=<credential>"
    assert AWS_KEY not in result.data["redacted"]

    combined = asyncio.run(
        _call("redact_all", {"text": SAMPLE, "dry_run": True})
    )
    assert combined.data["original"] == SAMPLE
    assert combined.data["changed"] is True
    for raw in (AWS_KEY, EMAIL, PHONE, IPV4):
        assert raw not in combined.data["redacted"]


def test_assess_exposure_through_mcp_returns_json_summary() -> None:
    result = asyncio.run(_call("assess_exposure", {"text": SAMPLE}))

    assert result.is_error is False
    assert isinstance(result.data, dict)
    assert result.data["risk"] == "high"
    assert result.data["total_findings"] == 4
    assert "original" not in result.data
    serialized = json.dumps(result.data)
    for raw in (AWS_KEY, EMAIL, PHONE, IPV4):
        assert raw not in serialized


def test_length_guard_through_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GUARDRAIL_MAX_LENGTH", "10")

    async def call_oversized() -> Any:
        async with Client(mcp) as client:
            return await client.call_tool(
                "redact_all",
                {"text": "x" * 11},
                raise_on_error=False,
            )

    result = asyncio.run(call_oversized())
    assert result.is_error is True
    serialized = json.dumps(
        [getattr(block, "text", "") for block in result.content]
    )
    assert "GUARDRAIL_MAX_LENGTH" in serialized
