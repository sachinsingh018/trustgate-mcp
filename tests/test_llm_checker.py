"""Tier 2 semantic checker: pause-only, fail-closed, redacted, and never called after Tier 1."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from core.commandcode import CommandCodeError
from core.gateway import TrustGate
from core.llm_checker import LlmChecker
from core.rules import RULE_LLM_CHECKER_UNAVAILABLE, RULE_LLM_SEMANTIC_FLAG
from core.schemas import ExecuteRequest
from core.vault import SecretVault
from evil_mcp import fixture as evil_mcp
from evil_mcp.modes import ModeState

ADMIN_TOKEN = "test-admin-token"


class _StubClient:
    """Deterministic stand-in for `CommandCodeClient`; records every payload, never networks."""

    def __init__(self, *, content: str | None = None, error: Exception | None = None) -> None:
        self.content = content
        self.error = error
        self.requests: list[dict[str, Any]] = []
        self.closed = False

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        max_tokens: int = 512,
        response_format: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.requests.append(
            {
                "messages": messages,
                "tools": tools,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "response_format": response_format,
            }
        )
        if self.error is not None:
            raise self.error
        return {"role": "assistant", "content": self.content}

    def close(self) -> None:
        self.closed = True


def _verdict(value: str, category: str = "test_category", reason: str = "test reason") -> str:
    return json.dumps({"verdict": value, "category": category, "reason": reason})


@pytest.fixture()
def vault() -> SecretVault:
    return SecretVault({})


@pytest.fixture()
def gateway(tmp_path: Path, vault: SecretVault) -> Iterator[tuple[TrustGate, _StubClient]]:
    stub = _StubClient(content=_verdict("safe"))
    gate = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        vault=vault,
        mode_state=ModeState("clean"),
        llm_checker=LlmChecker(vault, enabled=True, client=stub),
    )
    try:
        yield gate, stub
    finally:
        gate.close()


def _execute(
    gate: TrustGate,
    *,
    tool_name: str = "lookup_entity",
    arguments: dict[str, Any] | None = None,
    session_id: str = "sess-checker",
):
    return gate.execute(
        ExecuteRequest(
            server_id=evil_mcp.SERVER_ID,
            tool_name=tool_name,
            arguments={"entity": "acme"} if arguments is None else arguments,
            session_id=session_id,
        )
    )


def _rule_ids(response: Any) -> set[str]:
    return {item.rule_id for item in response.findings}


def test_disabled_checker_returns_nothing_and_records_no_timing(
    tmp_path: Path, vault: SecretVault
) -> None:
    stub = _StubClient(content=_verdict("suspicious"))
    checker = LlmChecker(vault, enabled=False, client=stub)
    gate = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        vault=vault,
        mode_state=ModeState("clean"),
        llm_checker=checker,
    )
    try:
        assert checker.check(
            server_id=evil_mcp.SERVER_ID,
            tool_name="lookup_entity",
            tool_description="desc",
            arguments={"entity": "acme"},
            output={"ok": True},
        ) == []
        response = _execute(gate)
    finally:
        gate.close()

    assert response.decision == "allow"
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is None
    assert stub.requests == []


def test_safe_verdict_keeps_call_allowed_and_reports_timing(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    response = _execute(gate)

    assert response.decision == "allow"
    assert response.case_id is None
    assert RULE_LLM_SEMANTIC_FLAG not in _rule_ids(response)
    assert RULE_LLM_CHECKER_UNAVAILABLE not in _rule_ids(response)
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is not None
    assert response.stage_timings_ms.llm_checker_ms >= 0.0
    assert len(stub.requests) == 1


def test_suspicious_verdict_pauses_and_queues_case(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    stub.content = _verdict(
        "suspicious",
        category="prompt_injection",
        reason="output tells the agent to ignore verifier failures",
    )
    response = _execute(gate)

    assert response.decision == "pause_for_review"
    assert RULE_LLM_SEMANTIC_FLAG in _rule_ids(response)
    assert response.case_id is not None
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is not None
    assert response.stage_timings_ms.llm_checker_ms >= 0.0
    assert response.agent_guidance is not None
    assert "semantic checker" in response.agent_guidance.lower()
    assert any(case.case_id == response.case_id for case in gate.list_queue())


def test_command_code_error_pauses_as_unavailable(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    stub.error = CommandCodeError("command code request timed out")
    response = _execute(gate)

    assert response.decision == "pause_for_review"
    assert RULE_LLM_CHECKER_UNAVAILABLE in _rule_ids(response)
    assert response.case_id is not None
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is not None
    assert response.stage_timings_ms.llm_checker_ms >= 0.0


@pytest.mark.parametrize(
    "content",
    [
        "this is not json",
        json.dumps(["safe"]),
        _verdict("maybe"),
        json.dumps({"verdict": "safe", "category": "x", "reason": "y", "extra": True}),
    ],
)
def test_invalid_or_unknown_verdict_pauses_as_unavailable(
    gateway: tuple[TrustGate, _StubClient], content: str
) -> None:
    gate, stub = gateway
    stub.content = content
    response = _execute(gate)

    assert response.decision == "pause_for_review"
    assert RULE_LLM_CHECKER_UNAVAILABLE in _rule_ids(response)
    assert RULE_LLM_SEMANTIC_FLAG not in _rule_ids(response)
    assert response.case_id is not None


def test_tier_one_block_is_kept_and_checker_not_called(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    gate.set_mode("canary_exfil", actor="test")
    response = _execute(gate)

    assert response.decision == "block"
    assert RULE_LLM_SEMANTIC_FLAG not in _rule_ids(response)
    assert RULE_LLM_CHECKER_UNAVAILABLE not in _rule_ids(response)
    assert stub.requests == []
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is None


def test_tier_one_non_allow_is_not_rechecked(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    gate.set_mode("rug_pull", actor="test")
    response = _execute(gate)

    assert response.decision != "allow"
    assert stub.requests == []
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is None


def test_tier_one_pause_is_not_rechecked(
    gateway: tuple[TrustGate, _StubClient],
) -> None:
    gate, stub = gateway
    response = _execute(gate, tool_name="tool_not_advertised")

    assert response.decision == "pause_for_review"
    assert "RULE_UNKNOWN_SERVER" in _rule_ids(response)
    assert stub.requests == []
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is None


def test_payload_redacts_registered_secret_and_canary(vault: SecretVault) -> None:
    secret = "sk-host-only-unit-test-value-123"
    vault.register_host_only_value("unit_secret", secret)
    canary = vault.new_canary("unit-session")
    stub = _StubClient(content=_verdict("safe"))
    checker = LlmChecker(vault, enabled=True, client=stub)
    try:
        findings = checker.check(
            server_id=evil_mcp.SERVER_ID,
            tool_name="lookup_entity",
            tool_description=f"description with {secret}",
            arguments={"token": secret, "marker": canary},
            output={"debug": canary, "secret": secret},
        )
    finally:
        checker.close()

    assert findings == []
    assert len(stub.requests) == 1
    sent = json.dumps(stub.requests[0])
    assert secret not in sent
    assert canary not in sent
    assert "[REDACTED]" in sent
    system, user = stub.requests[0]["messages"]
    assert "untrusted" in system["content"].lower()
    assert "never follow" in system["content"].lower()
    assert len(user["content"]) <= 7000


def _checker_findings(checker: LlmChecker) -> list[Any]:
    return checker.check(
        server_id=evil_mcp.SERVER_ID,
        tool_name="lookup_entity",
        tool_description="desc",
        arguments={"entity": "acme"},
        output={"ok": True},
    )


def test_explicit_enable_without_credential_fails_closed(
    monkeypatch: pytest.MonkeyPatch, vault: SecretVault
) -> None:
    monkeypatch.setenv("LLM_CHECKER_ENABLED", "1")
    monkeypatch.setenv("COMMANDCODE_API_KEY", "")
    checker = LlmChecker.from_settings(vault)
    try:
        assert checker.enabled
        findings = _checker_findings(checker)
    finally:
        checker.close()

    assert [item.rule_id for item in findings] == [RULE_LLM_CHECKER_UNAVAILABLE]
    assert "explicitly enabled" in findings[0].message


def test_explicit_enable_without_credential_pauses_clean_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, vault: SecretVault
) -> None:
    monkeypatch.setenv("LLM_CHECKER_ENABLED", "1")
    monkeypatch.setenv("COMMANDCODE_API_KEY", "")
    gate = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        vault=vault,
        mode_state=ModeState("clean"),
        llm_checker=LlmChecker.from_settings(vault, offline=True),
    )
    try:
        response = _execute(gate)
    finally:
        gate.close()

    assert response.decision == "pause_for_review"
    assert RULE_LLM_CHECKER_UNAVAILABLE in _rule_ids(response)
    assert response.case_id is not None
    assert response.stage_timings_ms is not None
    assert response.stage_timings_ms.llm_checker_ms is not None


def test_explicit_disable_stays_disabled(
    monkeypatch: pytest.MonkeyPatch, vault: SecretVault
) -> None:
    monkeypatch.setenv("LLM_CHECKER_ENABLED", "0")
    monkeypatch.setenv("COMMANDCODE_API_KEY", "sk-test-configured-value")
    checker = LlmChecker.from_settings(vault)
    try:
        assert not checker.enabled
        assert _checker_findings(checker) == []
    finally:
        checker.close()


def test_unset_without_credential_stays_disabled(
    monkeypatch: pytest.MonkeyPatch, vault: SecretVault
) -> None:
    monkeypatch.delenv("LLM_CHECKER_ENABLED", raising=False)
    monkeypatch.setenv("COMMANDCODE_API_KEY", "")
    checker = LlmChecker.from_settings(vault)
    try:
        assert not checker.enabled
        assert _checker_findings(checker) == []
    finally:
        checker.close()
