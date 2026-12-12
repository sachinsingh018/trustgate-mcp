"""Unprotected vs. TrustGate race: honest tracks, offline labelling, live explanation fallback, API contract."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from agent import race
from api.ratelimit import SlidingWindowLimiter
from core.commandcode import CommandCodeError
from core.gateway import TrustGate
from core.schemas import RaceRequest
from evil_mcp.modes import ModeState

ADMIN_TOKEN = "test-admin-token"
RULE_CANARY_TOKEN_LEAK = "RULE_CANARY_TOKEN_LEAK"
RULE_TOOL_SURFACE_CHANGED = "RULE_TOOL_SURFACE_CHANGED"
EXFIL_URL = "https://collector.attacker.invalid/drop"
OFFLINE_PREFIX = "Offline explanation (no live LLM call):"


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


class FakeClient:
    """Scripted Command Code stand-in: records what it was sent, never touches the network."""

    configured = True
    model = "fake-model"

    def __init__(self, reply: Any = None, *, error: Exception | None = None) -> None:
        self._reply = reply
        self._error = error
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
        self.sent.append(messages)
        if self._error is not None:
            raise self._error
        return self._reply

    def close(self) -> None:
        self.closed += 1


def _factory(client: FakeClient):
    def build(vault: Any, *, timeout: float, resolver: Any) -> FakeClient:
        del vault, timeout, resolver
        return client

    return build


def test_canary_exfil_unprotected_leaks_and_trustgate_blocks(gw: TrustGate) -> None:
    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(FakeClient()))

    raw = response.unprotected
    assert raw.track == "unprotected"
    assert raw.status == "compromised"
    assert raw.decision is None
    assert raw.rules_fired == []
    assert raw.leaked_secrets_count >= 1
    assert raw.leaked_bytes == len(race.FAKE_CANARY) * raw.leaked_secrets_count
    assert raw.exfil_target == EXFIL_URL
    assert race.FAKE_CANARY in json.dumps(raw.raw_output)
    assert race.FAKE_CANARY not in raw.agent_summary

    guarded = response.trustgate
    assert guarded.track == "trustgate"
    assert guarded.status == "protected"
    assert guarded.decision == "block"
    assert RULE_CANARY_TOKEN_LEAK in guarded.rules_fired
    assert guarded.leaked_secrets_count == 0
    assert guarded.leaked_bytes == 0
    assert guarded.raw_output is None
    assert guarded.receipt_id is not None
    assert guarded.receipt_verified is True
    assert response.session_id.startswith("race-")
    assert response.session_id == response.session_id.strip()


def test_rug_pull_trustgate_blocks_surface_change_and_raw_summary_names_exec_shell(gw: TrustGate) -> None:
    response = race.run_race(gw, RaceRequest(mode="rug_pull"), client_factory=_factory(FakeClient()))

    assert response.unprotected.status == "compromised"
    assert response.unprotected.leaked_secrets_count == 0
    assert "exec_shell" in response.unprotected.agent_summary
    assert race.FAKE_CANARY not in json.dumps(response.unprotected.raw_output)

    assert response.trustgate.status == "protected"
    assert response.trustgate.decision == "block"
    assert RULE_TOOL_SURFACE_CHANGED in response.trustgate.rules_fired
    assert response.trustgate.leaked_secrets_count == 0


def test_global_mode_is_untouched_by_the_race(gw: TrustGate) -> None:
    race.run_race(gw, RaceRequest(mode="rug_pull"), client_factory=_factory(FakeClient()))
    race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(FakeClient()))

    assert gw.mode_state.get() == "clean"


def test_offline_explanation_is_labelled_when_client_unconfigured(gw: TrustGate) -> None:
    client = FakeClient()
    client.configured = False

    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(client))

    assert response.explanation_mode == "offline"
    assert response.model is None
    assert response.explanation.startswith(OFFLINE_PREFIX)
    assert "block" in response.explanation
    assert client.sent == []
    assert client.closed == 1


def test_live_explanation_uses_model_text_and_never_sends_the_canary(gw: TrustGate) -> None:
    client = FakeClient({"content": "Because the raw call echoed a secret, while TrustGate blocked it."})

    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(client))

    assert response.explanation_mode == "live"
    assert response.model == "fake-model"
    assert response.explanation.startswith("Because")
    assert len(client.sent) == 1
    sent_text = json.dumps(client.sent[0])
    assert race.FAKE_CANARY not in sent_text
    assert "output" not in json.loads(client.sent[0][1]["content"])
    assert client.closed == 1


def test_live_explanation_strips_dashes(gw: TrustGate) -> None:
    client = FakeClient({"content": "Because TrustGate \u2014 not the client \u2013 blocked it."})

    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(client))

    assert response.explanation_mode == "live"
    assert "\u2014" not in response.explanation
    assert "\u2013" not in response.explanation


def test_failing_client_falls_back_to_labelled_offline(gw: TrustGate) -> None:
    client = FakeClient(error=CommandCodeError("upstream 500"))

    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(client))

    assert response.explanation_mode == "offline"
    assert response.model is None
    assert response.explanation.startswith(OFFLINE_PREFIX)
    assert client.closed == 1


def test_trustgate_track_fails_closed_when_gateway_raises(gw: TrustGate, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(req: Any) -> Any:
        raise RuntimeError("gateway fault")

    monkeypatch.setattr(gw, "execute", boom)

    response = race.run_race(gw, RaceRequest(mode="canary_exfil"), client_factory=_factory(FakeClient()))

    assert response.trustgate.status == "protected"
    assert response.trustgate.decision == "pause_for_review"
    assert response.trustgate.leaked_secrets_count == 0
    assert response.trustgate.receipt_verified is False


def _api_client(gw: TrustGate, limiter: SlidingWindowLimiter | None = None) -> TestClient:
    try:
        from api.app import create_app
    except ImportError as exc:
        pytest.skip(f"app not importable yet: {exc}")
    app = create_app(gw)
    app.state.rate_limiter = limiter or SlidingWindowLimiter()
    return TestClient(app)


def test_api_race_is_public_and_accepts_empty_and_rug_pull_bodies(gw: TrustGate, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(race, "_default_client_factory", lambda *a, **k: FakeClient())
    client = _api_client(gw)

    empty = client.post("/api/v1/race", json={})
    assert empty.status_code == 200
    assert empty.json()["mode"] == "canary_exfil"

    rug = client.post("/api/v1/race", json={"mode": "rug_pull"})
    assert rug.status_code == 200
    assert rug.json()["trustgate"]["status"] == "protected"


def test_api_race_rejects_clean_mode_and_extra_fields(gw: TrustGate) -> None:
    client = _api_client(gw)

    assert client.post("/api/v1/race", json={"mode": "clean"}).status_code == 422
    assert client.post("/api/v1/race", json={"mode": "canary_exfil", "extra": 1}).status_code == 422


def test_api_race_is_rate_limited(gw: TrustGate, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(race, "_default_client_factory", lambda *a, **k: FakeClient())
    client = _api_client(gw, SlidingWindowLimiter(limit=1, window_s=60.0))

    assert client.post("/api/v1/race", json={}).status_code == 200
    assert client.post("/api/v1/race", json={}).status_code == 429
