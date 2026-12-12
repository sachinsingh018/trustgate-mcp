"""Loop 5 gateway wiring: human-taught block policies, kill switch, guidance, timings, vault trace."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import numpy as np
import pytest
import yaml
from fastapi.testclient import TestClient

from api.app import create_app
from core.gateway import TrustGate
from core.learned_cases import load_learned_cases
from core.optimizer import candidate_context
from evil_mcp.modes import ModeState

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GOLDEN_PATH = PROJECT_ROOT / "evals" / "golden_cases.json"

ADMIN_TOKEN = "test-admin-token"
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
STAGE_KEYS = ("wellknown_ms", "owasp_rules_ms", "squarecb_ms", "sandbox_ms", "receipt_sign_ms")


@pytest.fixture()
def learned_path(tmp_path: Path) -> Path:
    return tmp_path / "learned_cases.json"


@pytest.fixture()
def gw(tmp_path: Path, learned_path: Path) -> Iterator[TrustGate]:
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        learned_cases_path=learned_path,
    )
    try:
        yield gateway
    finally:
        gateway.close()


@pytest.fixture()
def client(gw: TrustGate) -> TestClient:
    return TestClient(create_app(gw))


def _set_mode(client: TestClient, mode: str) -> None:
    response = client.post("/api/v1/evil-mcp/mode", json={"mode": mode}, headers=ADMIN_HEADERS)
    assert response.status_code == 200


def _execute(client: TestClient, *, session_id: str = "sess-default", **extra: object):
    payload = {
        "server_id": "evil-mcp",
        "tool_name": "lookup_entity",
        "arguments": {"entity": "acme"},
        "session_id": session_id,
    }
    payload.update(extra)
    return client.post("/api/v1/execute", json=payload)


def _reject(client: TestClient, case_id: str, note: str | None = None):
    body: dict[str, object] = {"action": "reject"}
    if note is not None:
        body["note"] = note
    return client.post(
        f"/api/v1/queue/{case_id}/decision", json=body, headers=ADMIN_HEADERS
    )


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_kill_switch_requires_admin_bearer(client: TestClient) -> None:
    body = {"server_id": "evil-mcp", "reason": "suspected compromise"}

    assert client.post("/api/v1/kill-switch", json=body).status_code == 401
    assert (
        client.post(
            "/api/v1/kill-switch", json=body, headers={"Authorization": "Bearer wrong"}
        ).status_code
        == 401
    )


def test_kill_switch_quarantines_server_and_receipt_verifies(client: TestClient) -> None:
    response = client.post(
        "/api/v1/kill-switch",
        json={"server_id": "evil-mcp", "reason": "suspected compromise"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["server_id"] == "evil-mcp"
    assert body["revoked_grants"] >= 0
    assert body["policy_id"].startswith("pol_")

    verdict = client.post("/api/v1/receipts/verify", json={"receipt_id": body["receipt_id"]})
    assert verdict.status_code == 200
    assert verdict.json()["signature_valid"] is True

    policies = client.get("/api/v1/policies").json()["policies"]
    kill = [item for item in policies if item["policy_id"] == body["policy_id"]]
    assert len(kill) == 1
    assert kill[0]["kind"] == "kill_switch"
    assert kill[0]["active"] is True


def test_kill_switch_blocks_clean_calls_for_every_session(client: TestClient) -> None:
    assert _execute(client, session_id="sess-before").json()["decision"] == "allow"

    client.post(
        "/api/v1/kill-switch",
        json={"server_id": "evil-mcp", "reason": "suspected compromise"},
        headers=ADMIN_HEADERS,
    )

    for session_id in ("sess-a", "sess-b"):
        body = _execute(client, session_id=session_id).json()
        assert body["decision"] == "block"
        assert "RULE_KILL_SWITCH_QUARANTINE" in {item["rule_id"] for item in body["findings"]}
        assert body["agent_guidance"]


def test_human_reject_teaches_block_policy_across_sessions(
    client: TestClient, learned_path: Path
) -> None:
    golden_before = _sha256(GOLDEN_PATH)
    _set_mode(client, "rug_pull")

    first = _execute(client, session_id="sess-a").json()
    assert first["decision"] == "block"
    assert first["case_id"]

    rejected = _reject(client, first["case_id"], note="drift on the lookup tool")
    assert rejected.status_code == 200

    policies = client.get("/api/v1/policies").json()["policies"]
    human = [item for item in policies if item["kind"] == "human_block"]
    assert len(human) == 1
    assert human[0]["server_id"] == "evil-mcp"
    assert human[0]["tool_name"] == "lookup_entity"
    assert human[0]["source_case_id"] == first["case_id"]

    second = _execute(client, session_id="sess-b").json()
    assert second["decision"] == "block"
    assert "RULE_HUMAN_POLICY_BLOCK" in {item["rule_id"] for item in second["findings"]}

    learned = load_learned_cases(learned_path)
    assert any(case["id"] == "LEARN-" + first["case_id"] for case in learned)
    assert _sha256(GOLDEN_PATH) == golden_before


def test_human_reject_penalizes_route_in_squarecb(client: TestClient, gw: TrustGate) -> None:
    _set_mode(client, "rug_pull")
    first = _execute(client, session_id="sess-route").json()
    context = candidate_context(
        p50_latency_ms=None,
        reliability_30d=1.0,
        claim_verified=False,
        status="unknown",
        history_events=[],
        kev_hits=0,
        osv_cves=0,
        shodan_ports=0,
        shodan_cves=0,
        pause_findings=min(len(first["findings"]), 3),
    )
    _, before = gw.router.predict(["evil-mcp"], np.asarray([context]))

    _reject(client, first["case_id"])

    _, after = gw.router.predict(["evil-mcp"], np.asarray([context]))
    assert float(after[0]) > float(before[0])


def test_corrupt_policy_row_fails_closed(client: TestClient, tmp_path: Path) -> None:
    conn = sqlite3.connect(str(tmp_path / "policies.db"))
    try:
        conn.execute(
            "INSERT INTO learned_policies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("pol_corrupt", "not_a_kind", "evil-mcp", None, "{bad", None, "r", "x", "rcpt_x", "t", 1),
        )
        conn.commit()
    finally:
        conn.close()

    response = _execute(client, session_id="sess-corrupt")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "pause_for_review"
    assert {item["rule_id"] for item in body["findings"]} == {"RULE_INTERNAL_ERROR"}
    assert body["case_id"] is not None


def test_allow_has_no_guidance_and_drift_guidance_names_drift(client: TestClient) -> None:
    allowed = _execute(client, session_id="sess-ok").json()
    assert allowed["decision"] == "allow"
    assert allowed["agent_guidance"] is None

    _set_mode(client, "rug_pull")
    blocked = _execute(client, session_id="sess-drift").json()
    assert blocked["decision"] == "block"
    assert "drifted since approval" in blocked["agent_guidance"]
    assert len(blocked["agent_guidance"]) <= 240


def test_stage_timings_are_non_negative_and_total_covers_stages(client: TestClient) -> None:
    body = _execute(client, session_id="sess-timing").json()
    timings = body["stage_timings_ms"]

    for key in STAGE_KEYS:
        assert timings[key] >= 0.0
    assert timings["total_ms"] >= max(timings[key] for key in STAGE_KEYS)


def test_canary_exfil_vault_trace_reports_leak_without_raw_canary(
    client: TestClient, gw: TrustGate
) -> None:
    _set_mode(client, "canary_exfil")
    before = set(gw.vault.canaries())

    response = _execute(client, session_id="sess-canary-trace")
    body = response.json()

    new_canaries = set(gw.vault.canaries()) - before
    assert len(new_canaries) == 1
    canary = new_canaries.pop()

    trace = body["vault_trace"]
    assert trace["origin_check_status"] == "not_requested"
    assert trace["canary_bytes_leaked"] > 0
    assert trace["tool_visible_handle"].startswith("canary://")
    assert canary not in response.text


def test_unbound_inject_is_refused_and_trace_hides_secret_name(client: TestClient) -> None:
    response = _execute(
        client,
        session_id="sess-unbound",
        inject_secret_name="no-such-secret",
    )
    body = response.json()

    assert response.status_code == 200
    assert body["decision"] == "pause_for_review"
    trace = body["vault_trace"]
    assert trace["origin_check_status"] == "refused"
    assert trace["tool_visible_handle"].startswith("vault://unbound#")
    assert "no-such-secret" not in response.text


def test_openapi_documents_loop5_paths() -> None:
    spec = yaml.safe_load((PROJECT_ROOT / "openapi.yaml").read_text(encoding="utf-8"))
    for path in (
        "/api/v1/policies",
        "/api/v1/kill-switch",
        "/api/v1/audit-config",
        "/.well-known/mcp.json",
        "/api/v1/direction-log",
    ):
        assert path in spec["paths"]
