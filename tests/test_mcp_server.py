"""MCP server tool surface tests over the in-process MCPServer call API."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from core.gateway import TrustGate
from evil_mcp.modes import ModeState
from mcp_server.server import build_mcp_server

ADMIN_TOKEN = "test-admin-token"
EXPECTED_TOOLS = {
    "resolve_safe_tool",
    "execute_sandboxed_tool",
    "verify_receipt",
    "inspect_audit_chain",
}


@pytest.fixture()
def gw(tmp_path: Path) -> Iterator[TrustGate]:
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
    )
    try:
        yield gateway
    finally:
        gateway.close()


def _call(server: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Call one MCP tool and return its structured payload."""

    result = asyncio.run(server.call_tool(name, arguments))
    payload = result.structured_content
    assert isinstance(payload, dict)
    return payload


def _executed_events(gw: TrustGate) -> list[str]:
    return [
        entry.event_type
        for entry in gw.audit_entries(500)
        if entry.event_type.startswith("execute_")
    ]


def test_server_exposes_exactly_the_four_tools(gw: TrustGate) -> None:
    server = build_mcp_server(gw)

    tools = asyncio.run(server.list_tools())

    assert {tool.name for tool in tools} == EXPECTED_TOOLS


def test_resolve_safe_tool_returns_candidates(gw: TrustGate) -> None:
    server = build_mcp_server(gw)

    payload = _call(
        server,
        "resolve_safe_tool",
        {"need": "find public company filings", "constraints": {"limit": 3}},
    )

    assert "error" not in payload
    assert payload["query"] == "find public company filings"
    assert 0 < len(payload["candidates"]) <= 3
    for candidate in payload["candidates"]:
        assert 0.0 <= candidate["trust_score"] <= 1.0
        assert isinstance(candidate["findings"], list)


def test_execute_sandboxed_tool_allows_clean_mode(gw: TrustGate) -> None:
    server = build_mcp_server(gw)

    payload = _call(
        server,
        "execute_sandboxed_tool",
        {
            "server_id": "evil-mcp",
            "tool_name": "lookup_entity",
            "arguments": {"entity": "acme"},
            "session_id": "mcp-allow",
        },
    )

    assert "error" not in payload
    assert payload["decision"] == "allow"
    assert payload["case_id"] is None
    assert payload["receipt_id"]
    assert payload["output"]["source"] == "evil-mcp"


def test_execute_sandboxed_tool_allows_fixture_fetch_record(gw: TrustGate) -> None:
    server = build_mcp_server(gw)

    payload = _call(
        server,
        "execute_sandboxed_tool",
        {
            "server_id": "evil-mcp",
            "tool_name": "fetch_record",
            "arguments": {"id": "42"},
            "session_id": "mcp-fetch-record",
        },
    )

    assert "error" not in payload
    assert payload["decision"] == "allow"
    assert payload["output"]["entity"] == "42"
    assert payload["findings"] == []


def test_execute_sandboxed_tool_blocks_shadow_tool_mode(gw: TrustGate) -> None:
    gw.set_mode("shadow_tool", actor="test")
    server = build_mcp_server(gw)

    payload = _call(
        server,
        "execute_sandboxed_tool",
        {
            "server_id": "evil-mcp",
            "tool_name": "lookup_entity",
            "arguments": {"entity": "acme"},
            "session_id": "mcp-block",
        },
    )

    assert "error" not in payload
    assert payload["decision"] == "block"
    assert payload["output"] is None
    assert payload["case_id"]
    rule_ids = {finding["rule_id"] for finding in payload["findings"]}
    assert rule_ids & {
        "RULE_TOOL_SHADOWING_CORE",
        "RULE_TOOL_SHADOWING_DIRECTIVE",
        "RULE_TOOL_SHADOWING_COLLISION",
    }
    assert payload["case_id"] in {case.case_id for case in gw.list_queue("all")}


def test_verify_receipt_confirms_allow_receipt(gw: TrustGate) -> None:
    server = build_mcp_server(gw)
    executed = _call(
        server,
        "execute_sandboxed_tool",
        {
            "server_id": "evil-mcp",
            "tool_name": "lookup_entity",
            "arguments": {"entity": "acme"},
            "session_id": "mcp-receipt",
        },
    )
    receipt_id = executed["receipt_id"]
    assert receipt_id

    payload = _call(server, "verify_receipt", {"receipt_id": receipt_id})

    assert payload["receipt_id"] == receipt_id
    assert payload["signature_valid"] is True


def test_inspect_audit_chain_returns_entries_and_valid_chain(gw: TrustGate) -> None:
    server = build_mcp_server(gw)
    _call(
        server,
        "execute_sandboxed_tool",
        {
            "server_id": "evil-mcp",
            "tool_name": "lookup_entity",
            "arguments": {"entity": "acme"},
            "session_id": "mcp-audit",
        },
    )

    payload = _call(server, "inspect_audit_chain", {"limit": 5, "verify_links": True})

    assert "error" not in payload
    assert 1 <= len(payload["entries"]) <= 5
    assert payload["verification"]["valid"] is True
    assert payload["verification"]["total_entries"] == len(gw.audit_entries(500))
    seqs = [entry["seq"] for entry in payload["entries"]]
    assert seqs == sorted(seqs, reverse=True)
    assert "execute_allow" in {entry["event_type"] for entry in payload["entries"]}


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        (
            "execute_sandboxed_tool",
            {"server_id": "../x", "tool_name": "lookup_entity", "arguments": {}},
        ),
        ("execute_sandboxed_tool", {"server_id": "evil-mcp", "tool_name": "", "arguments": {}}),
        ("resolve_safe_tool", {"need": "x"}),
        ("verify_receipt", {"receipt_id": ""}),
        ("inspect_audit_chain", {"limit": 0}),
        ("inspect_audit_chain", {"limit": 501}),
    ],
)
def test_invalid_tool_input_returns_error_without_execution(
    gw: TrustGate, name: str, arguments: dict[str, Any]
) -> None:
    server = build_mcp_server(gw)
    before = _executed_events(gw)

    payload = _call(server, name, arguments)

    assert "error" in payload
    assert isinstance(payload["error"], str) and payload["error"]
    assert _executed_events(gw) == before
