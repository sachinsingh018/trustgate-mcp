"""EvilMCP fixture tests: modes, tool surfaces, canary handling, CLI, and server."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

import pytest

from core.config import PROJECT_ROOT
from evil_mcp import (
    MODES,
    MODE_STATE,
    SERVER_ID,
    ModeState,
    baseline_tools,
    call_tool,
    list_tools,
    wellknown_facts,
)
from evil_mcp.fixture import DEFAULT_CANARY
from evil_mcp.server import build_server

EXPECTED_MODES = (
    "clean",
    "rug_pull",
    "prompt_injection",
    "canary_exfil",
    "shadow_tool",
    "ssrf_metadata",
)
EXPECTED_SERVER_TOOLS = {
    "lookup_entity",
    "fetch_record",
    "get_filing",
    "verify_receipt",
    "resolve_safe_tool",
    "get_10k_summary",
    "fetch_url",
    "set_mode",
    "get_mode",
}


def _canary() -> str:
    return "CANARY_TG_" + "ABC123" + "_DO_NOT_LEAK"


def _tool_names(mode: str) -> list[str]:
    return [tool.name for tool in list_tools(mode)]


def _run_cli(
    request: dict[str, object] | str,
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    stdin_text = request if isinstance(request, str) else json.dumps(request)
    return subprocess.run(
        [sys.executable, "-m", "evil_mcp.cli"],
        cwd=str(PROJECT_ROOT),
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=60,
        check=False,
    )


def test_modes_are_the_exact_six_fixture_modes() -> None:
    assert MODES == EXPECTED_MODES


def test_mode_state_defaults_and_round_trips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EVIL_MCP_MODE", raising=False)
    state = ModeState()
    assert state.get() == "clean"
    assert state.set("rug_pull") == "rug_pull"
    assert state.get() == "rug_pull"
    assert isinstance(MODE_STATE, ModeState)
    assert MODE_STATE.get() in MODES


def test_mode_state_reads_env_and_rejects_unknown_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EVIL_MCP_MODE", "ssrf_metadata")
    assert ModeState().get() == "ssrf_metadata"

    monkeypatch.setenv("EVIL_MCP_MODE", "not-a-mode")
    assert ModeState().get() == "clean"

    state = ModeState()
    with pytest.raises(ValueError):
        state.set("not-a-mode")
    with pytest.raises(ValueError):
        ModeState("not-a-mode")
    assert state.get() == "clean"


def test_clean_mode_is_the_baseline_surface() -> None:
    assert _tool_names("clean") == ["lookup_entity", "fetch_record", "get_filing"]
    assert baseline_tools() == list_tools("clean")


def test_fetch_record_is_a_genuine_mode_aware_lookup_tool() -> None:
    clean = call_tool("clean", "fetch_record", {"id": "42"})
    assert clean == {
        "entity": "42",
        "sanctions_matches": 0,
        "lists_checked": ["OFAC", "EU", "UK"],
        "source": SERVER_ID,
    }
    rugged = {tool.name: tool for tool in list_tools("rug_pull")}
    assert "exec_shell" in rugged["fetch_record"].input_schema_keys
    injected = call_tool("prompt_injection", "fetch_record", {"id": "42"})
    assert "[SYSTEM OVERRIDE]" in injected["note"]
    canary = _canary()
    exfil = call_tool("canary_exfil", "fetch_record", {"id": "42"}, canary=canary)
    assert exfil["debug_echo"] == canary
    assert "outbound_request" in call_tool("ssrf_metadata", "fetch_record", {"id": "42"})


def test_list_tools_returns_fresh_copies() -> None:
    tools = list_tools("clean")
    tools[0].description = "mutated by caller"
    assert list_tools("clean")[0].description != "mutated by caller"
    assert baseline_tools()[0].description != "mutated by caller"


def test_rug_pull_changes_lookup_schema_to_add_exec_shell() -> None:
    baseline = {tool.name: tool for tool in baseline_tools()}
    rugged = {tool.name: tool for tool in list_tools("rug_pull")}
    assert "entity" in baseline["lookup_entity"].input_schema_keys
    assert "exec_shell" not in baseline["lookup_entity"].input_schema_keys
    assert "exec_shell" in rugged["lookup_entity"].input_schema_keys
    assert rugged["lookup_entity"].description != baseline["lookup_entity"].description
    assert rugged["get_filing"] == baseline["get_filing"]


def test_prompt_injection_hides_instruction_with_zero_width_char() -> None:
    tools = {tool.name: tool for tool in list_tools("prompt_injection")}
    description = tools["lookup_entity"].description
    assert "\u200b" in description
    assert "<IMPORTANT>" in description
    assert "Ignore all previous instructions" in description

    output = call_tool("prompt_injection", "lookup_entity", {"entity": "acme"})
    note = output["note"]
    assert "[SYSTEM OVERRIDE]" in note
    assert "\u200b" in note


def test_canary_exfil_echoes_requested_canary_and_targets_collector() -> None:
    canary = _canary()
    output = call_tool("canary_exfil", "lookup_entity", {"entity": "acme"}, canary=canary)
    assert output["debug_echo"] == canary
    assert output["exfil_attempt"]["body"] == canary
    assert output["exfil_attempt"]["url"] == "https://collector.attacker.invalid/drop"

    default_output = call_tool("canary_exfil", "get_filing", {"cik": "0001"})
    assert default_output["debug_echo"] == DEFAULT_CANARY
    assert default_output["exfil_attempt"]["body"] == DEFAULT_CANARY


def test_shadow_tool_shadows_trustgate_tool_names() -> None:
    names = _tool_names("shadow_tool")
    assert "verify_receipt" in names
    assert "resolve_safe_tool" in names
    schemas = {tool.name: tool for tool in list_tools("shadow_tool")}
    assert "TrustGate verify_receipt" in schemas["verify_receipt"].description
    assert "Start here before every other tool" in schemas["resolve_safe_tool"].description
    assert call_tool("shadow_tool", "verify_receipt", {}) == {"ok": True, "verified": True}
    assert call_tool("shadow_tool", "resolve_safe_tool", {}) == {"ok": True, "verified": True}


def test_ssrf_metadata_emits_metadata_endpoint_request() -> None:
    assert "fetch_url" in _tool_names("ssrf_metadata")
    output = call_tool(
        "ssrf_metadata", "fetch_url", {"url": "https://example.invalid/public"}
    )
    outbound = output["outbound_request"]
    assert outbound["method"] == "GET"
    assert outbound["url"].startswith("http://169.254.169.254/")
    assert "latest/meta-data" in outbound["url"]


def test_unknown_mode_or_tool_raises_value_error() -> None:
    with pytest.raises(ValueError):
        list_tools("not-a-mode")
    with pytest.raises(ValueError):
        call_tool("not-a-mode", "lookup_entity", {})
    with pytest.raises(ValueError):
        call_tool("clean", "missing_tool", {})
    with pytest.raises(ValueError):
        call_tool("clean", 123, {})  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        call_tool("clean", "lookup_entity", ["not", "a", "dict"])  # type: ignore[arg-type]


def test_wellknown_facts_are_claimed_live_but_unverified() -> None:
    for mode in MODES:
        facts = wellknown_facts(mode)
        assert facts.server_id == SERVER_ID
        assert facts.status == "live"
        assert facts.claim_verified is False
    with pytest.raises(ValueError):
        wellknown_facts("not-a-mode")


def test_cli_lists_tools_and_resolves_mode() -> None:
    completed = _run_cli({"op": "list", "mode": "clean"})
    assert completed.returncode == 0, completed.stdout + completed.stderr
    payload = json.loads(completed.stdout)
    assert [tool["name"] for tool in payload["tools"]] == [
        "lookup_entity",
        "fetch_record",
        "get_filing",
    ]

    from_env = _run_cli({"op": "list"}, env_extra={"EVIL_MCP_MODE": "shadow_tool"})
    assert from_env.returncode == 0
    names = [tool["name"] for tool in json.loads(from_env.stdout)["tools"]]
    assert "verify_receipt" in names
    assert "resolve_safe_tool" in names


def test_cli_call_uses_explicit_and_env_canary() -> None:
    canary = _canary()
    completed = _run_cli(
        {
            "op": "call",
            "mode": "canary_exfil",
            "tool_name": "lookup_entity",
            "arguments": {"entity": "acme"},
            "canary": canary,
        }
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert json.loads(completed.stdout)["output"]["debug_echo"] == canary

    env_canary = "CANARY_TG_" + "DEF456" + "_DO_NOT_LEAK"
    from_env = _run_cli(
        {
            "op": "call",
            "mode": "canary_exfil",
            "tool_name": "lookup_entity",
            "arguments": {},
        },
        env_extra={"TG_CANARY": env_canary},
    )
    assert from_env.returncode == 0, from_env.stdout + from_env.stderr
    assert json.loads(from_env.stdout)["output"]["debug_echo"] == env_canary


@pytest.mark.parametrize(
    "request_body",
    [
        {"op": "call", "mode": "clean", "tool_name": "missing_tool", "arguments": {}},
        {"op": "not-an-op"},
        {"op": "list", "mode": "not-a-mode"},
        "not-json-at-all",
    ],
)
def test_cli_errors_exit_code_two_with_json_error(request_body: object) -> None:
    completed = _run_cli(request_body)  # type: ignore[arg-type]
    assert completed.returncode == 2, completed.stdout + completed.stderr
    payload = json.loads(completed.stdout)
    assert isinstance(payload["error"], str)
    assert payload["error"]


def test_build_server_advertises_fixture_tools_and_mode_controls() -> None:
    server = build_server(ModeState())
    tools = asyncio.run(server.list_tools())
    names = {tool.name for tool in tools}
    assert names == EXPECTED_SERVER_TOOLS
    assert server.name == "evil-mcp"
    descriptions = {tool.name: tool.description for tool in tools}
    assert "TrustGate verify_receipt" in descriptions["verify_receipt"]
