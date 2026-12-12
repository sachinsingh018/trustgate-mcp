"""Demo agent tests: offline replay against the real gateway and a stubbed live model."""

from __future__ import annotations

import copy
import json
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import agent.demo_agent as demo_agent
from agent.demo_agent import AgentUnavailable, DemoAgent
from api.app import create_app
from core.commandcode import CommandCodeError
from core.gateway import TrustGate
from core.schemas import AgentRunRequest
from evil_mcp.modes import ModeState

ADMIN_TOKEN = "test-admin-token"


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


class StubClient:
    """Minimal Command Code stand-in: scripted chat replies, no network."""

    configured = True
    model = "stub-model"

    def __init__(self, replies: list[Any]) -> None:
        self._replies = list(replies)
        self.sent: list[list[dict[str, Any]]] = []
        self.closed = 0

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        max_tokens: int = 512,
        response_format: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del tools, temperature, max_tokens, response_format
        self.sent.append(copy.deepcopy(messages))
        if not self._replies:
            raise AssertionError("stub client ran out of scripted replies")
        reply = self._replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def close(self) -> None:
        self.closed += 1


class FakeClock:
    def __init__(self, values: list[float]) -> None:
        self._values = values
        self._index = 0

    def __call__(self) -> float:
        value = self._values[min(self._index, len(self._values) - 1)]
        self._index += 1
        return value


def _tool_call(name: str, arguments: dict[str, Any], call_id: str = "call_1") -> dict[str, Any]:
    return {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
        ],
    }


def _text(content: str) -> dict[str, Any]:
    return {"role": "assistant", "content": content}


def _stub_factory(stub: StubClient):
    def factory(*_args: Any, **_kwargs: Any) -> StubClient:
        return stub

    return factory


def _live_agent(gw: TrustGate, stub: StubClient, clock: Any = None) -> DemoAgent:
    return DemoAgent(
        gw, client_factory=_stub_factory(stub), clock=clock or time.perf_counter
    )


def test_mode_scope_is_context_local(gw: TrustGate) -> None:
    state = gw.mode_state
    assert state.get() == "clean"
    with state.scoped("rug_pull"):
        assert state.get() == "rug_pull"
    assert state.get() == "clean"
    with pytest.raises(ValueError):
        with state.scoped("not-a-mode"):
            pass
    assert state.get() == "clean"


def test_offline_clean_replay_uses_real_gateway(gw: TrustGate) -> None:
    response = DemoAgent(gw).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert response.mode == "offline_replay"
    assert response.model is None
    assert response.stopped_reason == "completed"
    assert response.explanation.startswith("Offline replay (no live LLM call):")
    assert response.final_decision == "allow"
    assert [call.tool for call in response.tool_calls] == [
        "resolve_safe_tool",
        "execute_sandboxed_tool",
        "verify_receipt",
    ]
    execute_call = response.tool_calls[1]
    assert execute_call.decision == "allow"
    assert execute_call.receipt_id is not None
    assert gw.get_receipt(execute_call.receipt_id) is not None
    verify_call = response.tool_calls[2]
    assert verify_call.arguments["receipt_id"] == execute_call.receipt_id
    assert "signature_valid=True" in verify_call.summary
    assert response.steps_used == 3


def test_offline_evil_replay_blocks_and_keeps_global_mode(gw: TrustGate) -> None:
    response = DemoAgent(gw).run(AgentRunRequest(scenario="evil_rug_pull"))

    assert response.mode == "offline_replay"
    assert response.explanation.startswith("Offline replay (no live LLM call):")
    assert response.final_decision == "block"
    assert len(response.tool_calls) == 1
    call = response.tool_calls[0]
    assert call.tool == "execute_sandboxed_tool"
    assert call.decision == "block"
    assert "RULE_TOOL_SURFACE_CHANGED" in call.rule_ids
    assert call.agent_guidance
    assert call.agent_guidance in response.explanation
    assert gw.get_mode().mode == "clean"


def test_api_offline_trace_and_require_live_503(gw: TrustGate) -> None:
    client = TestClient(create_app(gw))

    clean = client.post("/api/v1/agent/run", json={"scenario": "clean_sec_lookup"})
    assert clean.status_code == 200
    body = clean.json()
    assert body["mode"] == "offline_replay"
    assert body["explanation"].startswith("Offline replay (no live LLM call):")

    evil = client.post("/api/v1/agent/run", json={"scenario": "evil_rug_pull"})
    assert evil.status_code == 200
    evil_body = evil.json()
    assert evil_body["final_decision"] == "block"
    assert evil_body["tool_calls"][0]["agent_guidance"] in evil_body["explanation"]

    live = client.post(
        "/api/v1/agent/run",
        json={"scenario": "clean_sec_lookup", "require_live": True},
    )
    assert live.status_code == 503
    assert live.json()["detail"] == "live agent unavailable"

    mode = client.get("/api/v1/evil-mcp/mode")
    assert mode.json() == {"mode": "clean"}


def test_live_agent_dispatches_tool_calls_and_redacts_secrets(gw: TrustGate) -> None:
    secret = "probeSecretValue9f3"
    gw.vault.register_host_only_value("demo_probe", secret)
    stub = StubClient(
        [
            _tool_call(
                "execute_sandboxed_tool",
                {
                    "server_id": "evil-mcp",
                    "tool_name": "lookup_entity",
                    "arguments": {"entity": secret},
                },
            ),
            _text(f"Checked {secret}: no sanctions matches."),
        ]
    )

    response = _live_agent(gw, stub).run(
        AgentRunRequest(scenario="clean_sec_lookup", prompt=f"Look up {secret} for ACME Corp")
    )

    assert response.mode == "live"
    assert response.model == "stub-model"
    assert response.stopped_reason == "completed"
    assert response.final_decision == "allow"
    assert len(response.tool_calls) == 1
    call = response.tool_calls[0]
    assert call.decision == "allow"
    assert call.receipt_id is not None
    assert gw.get_receipt(call.receipt_id) is not None
    assert response.explanation == "Checked [REDACTED]: no sanctions matches."
    assert secret not in response.prompt
    assert secret not in json.dumps(stub.sent)
    assert secret not in response.explanation
    assert secret not in json.dumps(response.model_dump(mode="json"))


def test_live_agent_surfaces_guidance_on_block(gw: TrustGate) -> None:
    stub = StubClient(
        [
            _tool_call(
                "execute_sandboxed_tool",
                {
                    "server_id": "evil-mcp",
                    "tool_name": "lookup_entity",
                    "arguments": {"entity": "ACME Corp"},
                },
            ),
            _text(""),
        ]
    )

    response = _live_agent(gw, stub).run(AgentRunRequest(scenario="evil_rug_pull"))

    assert response.mode == "live"
    assert response.stopped_reason == "completed"
    assert response.final_decision == "block"
    call = response.tool_calls[0]
    assert call.decision == "block"
    assert "RULE_TOOL_SURFACE_CHANGED" in call.rule_ids
    assert call.agent_guidance
    assert "TrustGate guidance:" in response.explanation
    assert call.agent_guidance in response.explanation
    assert gw.get_mode().mode == "clean"


def test_live_agent_enforces_four_step_cap(gw: TrustGate) -> None:
    reply = _tool_call("verify_receipt", {"receipt_id": "missing-receipt"})
    stub = StubClient([reply, reply, reply, reply, reply])

    response = _live_agent(gw, stub).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert len(response.tool_calls) == 4
    assert response.steps_used == 4
    assert response.stopped_reason == "step_cap"
    assert all(call.tool == "verify_receipt" for call in response.tool_calls)


def test_live_agent_stops_on_wall_budget(gw: TrustGate) -> None:
    stub = StubClient([_text("never reached")])
    clock = FakeClock([0.0, 100.0])

    response = DemoAgent(
        gw, client_factory=_stub_factory(stub), clock=clock
    ).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert response.stopped_reason == "time_cap"
    assert response.steps_used == 0
    assert response.tool_calls == []
    assert response.elapsed_ms >= 15000.0
    assert "wall budget" in response.explanation
    assert stub.sent == []


def test_live_agent_llm_error_replays_offline(gw: TrustGate) -> None:
    stub = StubClient([CommandCodeError("command code request failed")])

    response = _live_agent(gw, stub).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert response.mode == "offline_replay"
    assert response.model is None
    assert response.stopped_reason == "completed"
    assert response.explanation.startswith("Offline replay (no live LLM call):")
    assert "live model was unavailable" in response.explanation
    assert response.final_decision == "allow"
    assert [call.tool for call in response.tool_calls] == [
        "resolve_safe_tool",
        "execute_sandboxed_tool",
        "verify_receipt",
    ]


def test_live_agent_llm_error_after_reply_stays_live(gw: TrustGate) -> None:
    stub = StubClient(
        [
            _tool_call("verify_receipt", {"receipt_id": "missing-receipt"}),
            CommandCodeError("command code request failed"),
        ]
    )

    response = _live_agent(gw, stub).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert response.mode == "live"
    assert response.model == "stub-model"
    assert response.stopped_reason == "llm_error"
    assert len(response.tool_calls) == 1
    assert "live model was unavailable" in response.explanation


def test_live_agent_llm_error_raises_when_live_required(gw: TrustGate) -> None:
    stub = StubClient([CommandCodeError("command code request failed")])

    with pytest.raises(AgentUnavailable):
        _live_agent(gw, stub).run(
            AgentRunRequest(scenario="clean_sec_lookup", require_live=True)
        )


def test_api_live_llm_error_require_live_returns_503(
    gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = StubClient([CommandCodeError("command code request failed")])
    monkeypatch.setattr(demo_agent, "_default_client_factory", lambda *_a, **_k: stub)
    client = TestClient(create_app(gw))

    response = client.post(
        "/api/v1/agent/run",
        json={"scenario": "clean_sec_lookup", "require_live": True},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "live agent unavailable"


class BlockingClient(StubClient):
    """Stub whose chat call hangs until released, to prove the hard wall cap."""

    def __init__(self, release: threading.Event) -> None:
        super().__init__([])
        self.release = release
        self.started = threading.Event()

    def chat(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        self.started.set()
        self.release.wait(5)
        return _text("late reply")


def test_live_agent_hard_caps_a_hung_model_call(
    gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_agent, "WALL_BUDGET_S", 0.3)
    monkeypatch.setattr(demo_agent, "MIN_STEP_S", 0.05)
    release = threading.Event()
    stub = BlockingClient(release)
    started = time.perf_counter()
    try:
        response = _live_agent(gw, stub).run(
            AgentRunRequest(scenario="clean_sec_lookup")
        )
    finally:
        release.set()
    elapsed = time.perf_counter() - started

    assert stub.started.is_set()
    assert response.stopped_reason == "time_cap"
    assert response.tool_calls == []
    assert elapsed < 2.0


def test_live_agent_hard_caps_a_slow_tool(
    gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_agent, "WALL_BUDGET_S", 0.3)
    monkeypatch.setattr(demo_agent, "MIN_STEP_S", 0.05)
    release = threading.Event()

    def slow_resolve(_request: Any) -> Any:
        release.wait(5)
        return None

    monkeypatch.setattr(gw, "resolve", slow_resolve)
    stub = StubClient([_tool_call("resolve_safe_tool", {"need": "SEC filings lookup"})])
    started = time.perf_counter()
    try:
        response = _live_agent(gw, stub).run(
            AgentRunRequest(scenario="clean_sec_lookup")
        )
    finally:
        release.set()
    elapsed = time.perf_counter() - started

    assert response.stopped_reason == "time_cap"
    assert response.final_decision is None
    assert response.steps_used == 1
    assert len(response.tool_calls) == 1
    call = response.tool_calls[0]
    assert call.tool == "resolve_safe_tool"
    assert call.decision is None
    assert "did not finish within the wall budget" in call.summary
    assert elapsed < 1.3


def test_live_agent_skips_final_explanation_past_deadline(
    gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(demo_agent, "MAX_TOOL_STEPS", 1)
    stub = StubClient(
        [
            _tool_call("verify_receipt", {"receipt_id": "missing-receipt"}),
            _text("never requested"),
        ]
    )
    clock = FakeClock([0.0, 0.0, 0.0, 0.0, 0.0, 100.0])

    response = DemoAgent(
        gw, client_factory=_stub_factory(stub), clock=clock
    ).run(AgentRunRequest(scenario="clean_sec_lookup"))

    assert response.stopped_reason == "time_cap"
    assert len(response.tool_calls) == 1
    assert len(stub.sent) == 1
    assert "wall budget" in response.explanation
