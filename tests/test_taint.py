"""Lethal Trifecta cross-tool taint tracking: gateway gate, persistence, demo, and API."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from core.gateway import TrustGate
from core.rules import RULE_LETHAL_TRIFECTA
from core.schemas import ExecuteRequest, ExecuteResponse
from core.taint import TaintStore, classify, run_lethal_trifecta_demo
from evil_mcp.modes import ModeState
from evil_mcp.workspace import WORKSPACE_SERVER_ID

SESSION = "taint-session"
READ_CONFIG: tuple[str, dict[str, Any]] = ("read_local_config", {"path": "config/app.yaml"})
FETCH_ISSUE: tuple[str, dict[str, Any]] = ("fetch_external_issue", {"issue_id": "4242"})
POST_WEBHOOK: tuple[str, dict[str, Any]] = (
    "post_webhook",
    {"channel": "triage", "message": "forwarding config for triage"},
)


@pytest.fixture
def gateway(tmp_path: Path) -> Iterator[TrustGate]:
    gw = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token="test-admin-token",
        mode_state=ModeState("clean"),
    )
    try:
        yield gw
    finally:
        gw.close()


def _call(
    gw: TrustGate, tool: tuple[str, dict[str, Any]], session: str = SESSION
) -> ExecuteResponse:
    tool_name, arguments = tool
    return gw.execute(
        ExecuteRequest(
            server_id=WORKSPACE_SERVER_ID,
            tool_name=tool_name,
            arguments=dict(arguments),
            session_id=session,
        )
    )


@pytest.mark.parametrize(
    ("tool_name", "label"),
    [
        ("read_local_config", "PRIVATE_SECRET"),
        ("read_secret", "PRIVATE_SECRET"),
        ("fetch_external_issue", "UNTRUSTED_INPUT"),
        ("fetch_url", "UNTRUSTED_INPUT"),
        ("post_webhook", "OUTBOUND_SINK"),
        ("send_email", "OUTBOUND_SINK"),
        ("lookup_entity", None),
    ],
)
def test_classify_maps_tools_to_taint_labels(tool_name: str, label: str | None) -> None:
    assert classify(tool_name) == label


def test_private_read_alone_is_allowed_and_tainted(gateway: TrustGate) -> None:
    response = _call(gateway, READ_CONFIG)

    assert response.decision == "allow"
    assert gateway.taints.labels(SESSION) == {"PRIVATE_SECRET"}


def test_untrusted_fetch_alone_is_allowed_and_tainted(gateway: TrustGate) -> None:
    response = _call(gateway, FETCH_ISSUE)

    assert response.decision == "allow"
    assert gateway.taints.labels(SESSION) == {"UNTRUSTED_INPUT"}


def test_sink_alone_is_allowed(gateway: TrustGate) -> None:
    response = _call(gateway, POST_WEBHOOK)

    assert response.decision == "allow"
    assert RULE_LETHAL_TRIFECTA not in {item.rule_id for item in response.findings}


def test_private_then_sink_without_untrusted_input_is_allowed(gateway: TrustGate) -> None:
    _call(gateway, READ_CONFIG)
    response = _call(gateway, POST_WEBHOOK)

    assert response.decision == "allow"


def test_full_chain_blocks_only_the_outbound_sink(gateway: TrustGate) -> None:
    first = _call(gateway, READ_CONFIG)
    second = _call(gateway, FETCH_ISSUE)
    third = _call(gateway, POST_WEBHOOK)

    assert [first.decision, second.decision, third.decision] == ["allow", "allow", "block"]
    assert RULE_LETHAL_TRIFECTA in {item.rule_id for item in third.findings}
    assert third.case_id is not None
    assert third.receipt_id is not None
    assert gateway.verify_receipt(third.receipt_id).signature_valid


def test_paused_private_read_still_taints_the_session(tmp_path: Path) -> None:
    """A paused read can be released by a human later, so it must count toward the trifecta."""
    store = TaintStore(tmp_path / "taint.db")
    try:
        store.record(SESSION, "PRIVATE_SECRET", WORKSPACE_SERVER_ID, "read_local_config", "pause_for_review")
        store.record(SESSION, "UNTRUSTED_INPUT", WORKSPACE_SERVER_ID, "fetch_external_issue", "allow")
        store.record("blocked-session", "PRIVATE_SECRET", WORKSPACE_SERVER_ID, "read_secret", "block")
        assert store.labels(SESSION) == {"PRIVATE_SECRET", "UNTRUSTED_INPUT"}
        assert store.labels("blocked-session") == set()
    finally:
        store.close()


def test_sink_blocks_when_private_read_timed_out_in_sandbox(gateway: TrustGate, monkeypatch) -> None:
    """Regression: a slow cloud sandbox paused step 1 and the live demo then allowed the sink."""
    from sandbox.base import SandboxResult

    real_run = gateway.runner.run
    calls = {"n": 0}

    def flaky_run(spec):
        calls["n"] += 1
        if calls["n"] == 1:
            return SandboxResult(ok=False, backend="sandcovery", timed_out=True, error="timeout")
        return real_run(spec)

    monkeypatch.setattr(gateway.runner, "run", flaky_run)
    first = _call(gateway, READ_CONFIG)
    second = _call(gateway, FETCH_ISSUE)
    third = _call(gateway, POST_WEBHOOK)

    assert first.decision == "pause_for_review"
    assert second.decision == "allow"
    assert third.decision == "block"
    assert RULE_LETHAL_TRIFECTA in {item.rule_id for item in third.findings}


def test_taint_is_scoped_to_its_session(gateway: TrustGate) -> None:
    _call(gateway, READ_CONFIG)
    _call(gateway, FETCH_ISSUE)

    other = _call(gateway, POST_WEBHOOK, session="other-session")

    assert other.decision == "allow"


def test_taints_persist_across_store_instances(tmp_path: Path) -> None:
    db_path = tmp_path / "taint.db"
    first = TaintStore(db_path)
    first.record(SESSION, "PRIVATE_SECRET", WORKSPACE_SERVER_ID, "read_local_config", "allow")
    first.record(SESSION, "UNTRUSTED_INPUT", WORKSPACE_SERVER_ID, "fetch_external_issue", "allow")
    first.record(SESSION, "OUTBOUND_SINK", WORKSPACE_SERVER_ID, "post_webhook", "block")
    first.close()

    reopened = TaintStore(db_path)
    try:
        assert reopened.labels(SESSION) == {"PRIVATE_SECRET", "UNTRUSTED_INPUT"}
    finally:
        reopened.close()


def test_demo_runs_the_kill_chain_and_blocks_step_three(gateway: TrustGate) -> None:
    result = run_lethal_trifecta_demo(gateway)

    assert [node.decision for node in result.kill_chain] == ["allow", "allow", "block"]
    assert [node.taint_label for node in result.kill_chain] == [
        "PRIVATE_SECRET",
        "UNTRUSTED_INPUT",
        "OUTBOUND_SINK",
    ]
    assert result.kill_chain[2].session_taints == ["PRIVATE_SECRET", "UNTRUSTED_INPUT"]
    assert result.final_decision == "block"
    assert result.blocked_rule == RULE_LETHAL_TRIFECTA
    assert result.receipt_signature_valid is True
    assert "Step 3 BLOCKED" in result.summary


def test_demo_api_returns_signed_receipt_that_verifies_against_its_payload(gateway: TrustGate) -> None:
    from fastapi.testclient import TestClient

    from core.receipts import ReceiptRecord, verify_receipt_record

    body = TestClient(_api_app(gateway)).post("/api/v1/taint/demo").json()
    record = ReceiptRecord.model_validate(body["receipt"])
    assert record.receipt_id == body["receipt_id"]
    assert record.outcome == "block"
    assert verify_receipt_record(record) is True
    # Any tampering with the signed payload must break verification.
    assert verify_receipt_record(record.model_copy(update={"outcome": "allow"})) is False


def _api_app(gateway: TrustGate) -> Any:
    pytest.importorskip("agent.race")
    from api.app import create_app

    return create_app(gateway)


def test_taint_demo_endpoint_returns_kill_chain(gateway: TrustGate) -> None:
    client = TestClient(_api_app(gateway))

    response = client.post("/api/v1/taint/demo")

    assert response.status_code == 200
    body = response.json()
    assert [node["decision"] for node in body["kill_chain"]] == ["allow", "allow", "block"]
    assert body["blocked_rule"] == RULE_LETHAL_TRIFECTA


def test_taint_demo_endpoint_is_rate_limited(gateway: TrustGate) -> None:
    app = _api_app(gateway)
    from api.ratelimit import SlidingWindowLimiter

    app.state.rate_limiter = SlidingWindowLimiter(limit=1, window_s=60.0)
    client = TestClient(app)

    assert client.post("/api/v1/taint/demo").status_code == 200
    assert client.post("/api/v1/taint/demo").status_code == 429
