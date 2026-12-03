"""Guardrail MCP server entry point."""

from __future__ import annotations

from fastmcp import FastMCP

from guardrail_mcp.tools import register_tools

mcp = FastMCP("Guardrail MCP")
register_tools(mcp)


def main() -> None:
    """Serve Guardrail MCP over SSE on the loopback interface."""
    mcp.run(transport="sse", host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()
