"""MCP tool registration for Guardrail MCP."""

from __future__ import annotations

from fastmcp import FastMCP

from guardrail_mcp.redactor import (
    assess_exposure,
    redact_all,
    redact_credentials,
    redact_personal_data,
)

TOOL_FUNCTIONS = (
    redact_credentials,
    redact_personal_data,
    redact_all,
    assess_exposure,
)


def register_tools(mcp: FastMCP) -> None:
    """Attach the Guardrail MCP tools to a FastMCP instance."""
    for tool in TOOL_FUNCTIONS:
        mcp.tool()(tool)


__all__ = ["TOOL_FUNCTIONS", "register_tools"]
