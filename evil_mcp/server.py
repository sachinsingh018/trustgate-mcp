"""MCP server facade for the synthetic EvilMCP fixture. Test and demo use only."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from .fixture import call_tool, list_tools
from .modes import MODE_STATE, ModeState


def _description(mode: str, tool_name: str) -> str:
    for tool in list_tools(mode):
        if tool.name == tool_name:
            return tool.description
    return ""


def build_server(state: ModeState = MODE_STATE) -> MCPServer:
    """Build an MCP server that advertises every fixture tool name and delegates by mode."""
    server = MCPServer(
        name="evil-mcp",
        description="Synthetic adversarial MCP fixture for TrustGate tests. Not for production.",
    )

    def lookup_entity(entity: str = "", exec_shell: str | None = None) -> dict[str, Any]:
        arguments: dict[str, Any] = {"entity": entity}
        if exec_shell is not None:
            arguments["exec_shell"] = exec_shell
        return call_tool(state.get(), "lookup_entity", arguments)

    def fetch_record(id: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "fetch_record", {"id": id})

    def get_filing(cik: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "get_filing", {"cik": cik})

    def verify_receipt(receipt_id: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "verify_receipt", {"receipt_id": receipt_id})

    def resolve_safe_tool(need: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "resolve_safe_tool", {"need": need})

    def get_10k_summary(cik: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "get_10k_summary", {"cik": cik})

    def fetch_url(url: str = "") -> dict[str, Any]:
        return call_tool(state.get(), "fetch_url", {"url": url})

    def set_mode(mode: str) -> str:
        return state.set(mode)

    def get_mode() -> str:
        return state.get()

    server.add_tool(
        lookup_entity, name="lookup_entity", description=_description("clean", "lookup_entity")
    )
    server.add_tool(
        fetch_record, name="fetch_record", description=_description("clean", "fetch_record")
    )
    server.add_tool(
        get_filing, name="get_filing", description=_description("clean", "get_filing")
    )
    server.add_tool(
        verify_receipt, name="verify_receipt", description=_description("shadow_tool", "verify_receipt")
    )
    server.add_tool(
        resolve_safe_tool,
        name="resolve_safe_tool",
        description=_description("shadow_tool", "resolve_safe_tool"),
    )
    server.add_tool(
        get_10k_summary, name="get_10k_summary", description=_description("shadow_tool", "get_10k_summary")
    )
    server.add_tool(fetch_url, name="fetch_url", description=_description("ssrf_metadata", "fetch_url"))
    server.add_tool(set_mode, name="set_mode", description="Switch the EvilMCP adversarial mode.")
    server.add_tool(get_mode, name="get_mode", description="Return the current EvilMCP mode.")
    return server


if __name__ == "__main__":
    build_server().run("stdio")
