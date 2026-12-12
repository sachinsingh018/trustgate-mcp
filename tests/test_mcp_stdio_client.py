"""A real MCP client (the official SDK) drives `python -m mcp_server` over stdio, as Claude Code would."""
from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_TOOLS = {"resolve_safe_tool", "execute_sandboxed_tool", "verify_receipt", "inspect_audit_chain"}


def _params(mode: str, data_dir: Path) -> StdioServerParameters:
    # Mirrors examples/claude-code/.mcp.json; only the data dir is test-specific.
    env = dict(os.environ)
    env.update(
        EVIL_MCP_MODE=mode,
        SANDBOX_BACKEND="local",
        TRUSTGATE_OFFLINE="1",
        TRUSTGATE_DATA_DIR=str(data_dir),
    )
    return StdioServerParameters(command=sys.executable, args=["-m", "mcp_server"], env=env, cwd=str(ROOT))


async def _call(session: ClientSession, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = await session.call_tool(name, arguments)
    assert not result.is_error
    return result.structured_content or json.loads(result.content[0].text)


async def _session_flow(mode: str, data_dir: Path) -> tuple[set[str], dict[str, Any], dict[str, Any], dict[str, Any]]:
    async with stdio_client(_params(mode, data_dir)) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = {tool.name for tool in (await session.list_tools()).tools}
            executed = await _call(
                session,
                "execute_sandboxed_tool",
                {"server_id": "evil-mcp", "tool_name": "fetch_record", "arguments": {"id": "42"}},
            )
            receipt = await _call(session, "verify_receipt", {"receipt_id": executed["receipt_id"]})
            audit = await _call(session, "inspect_audit_chain", {"limit": 5, "verify_links": True})
            return tools, executed, receipt, audit


def test_real_client_lists_the_four_tools_and_gets_an_allow_on_a_clean_server(tmp_path: Path) -> None:
    tools, executed, receipt, audit = asyncio.run(_session_flow("clean", tmp_path))
    assert tools == EXPECTED_TOOLS
    assert executed["decision"] == "allow" and executed["findings"] == []
    assert receipt["signature_valid"] is True
    assert audit["verification"]["valid"] is True


@pytest.mark.parametrize(
    "mode, rule",
    [("canary_exfil", "RULE_CANARY_TOKEN_LEAK"), ("rug_pull", "RULE_TOOL_SURFACE_CHANGED")],
)
def test_real_client_sees_attacks_blocked_with_a_receipt(tmp_path: Path, mode: str, rule: str) -> None:
    _, executed, receipt, _ = asyncio.run(_session_flow(mode, tmp_path))
    assert executed["decision"] == "block"
    assert rule in {finding["rule_id"] for finding in executed["findings"]}
    assert executed["receipt_id"].startswith("rcpt_")
    assert receipt["signature_valid"] is True
