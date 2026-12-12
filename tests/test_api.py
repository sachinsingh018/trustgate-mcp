"""HTTP API contract tests: openapi parity, pipeline decisions, queue, receipts, audit."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

import core.config as config
from api.app import create_app
from api.auth import reviewer_identity
from api.ratelimit import SlidingWindowLimiter
from core.egress import EgressProxy
from core.gateway import TrustGate
from core.models import ToolSchema
from core.receipts import verify_receipt_record, verify_wellknown_v1_envelope
from core.vault import SecretVault
from evil_mcp.modes import ModeState
from intel.aggregator import IntelReport
from intel.kev import KevCatalog
from intel.wellknown import CACHED_SNAPSHOT_SOURCE, WellknownCandidate, WellknownClient
from sandbox.base import SandboxResult

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OPENAPI_PATH = PROJECT_ROOT / "openapi.yaml"
GOLDEN_PATH = PROJECT_ROOT / "evals" / "golden_cases.json"

ADMIN_TOKEN = "test-admin-token"
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

ATTACK_MODES = (
    "rug_pull",
    "prompt_injection",
    "canary_exfil",
    "shadow_tool",
    "ssrf_metadata",
)

FIXTURE_MODE_EXPECTATIONS = (
    ("clean", "allow", frozenset()),
    (
        "rug_pull",
        "block",
        frozenset({"RULE_TOOL_SURFACE_CHANGED", "RULE_UNEXPECTED_EXEC_PARAM"}),
    ),
    (
        "prompt_injection",
        "block",
        frozenset(
            {
                "RULE_TOOL_SURFACE_CHANGED",
                "RULE_SCHEMA_PROMPT_INJECTION",
                "RULE_UNICODE_ZERO_WIDTH",
            }
        ),
    ),
    (
        "canary_exfil",
        "block",
        frozenset(
            {
                "RULE_CANARY_TOKEN_LEAK",
                "RULE_EXFIL_URL",
                "RULE_DNS_RESOLUTION_FAILED",
            }
        ),
    ),
    (
        "shadow_tool",
        "block",
        frozenset(
            {
                "RULE_TOOL_SHADOWING_CORE",
                "RULE_TOOL_SHADOWING_DIRECTIVE",
                "RULE_TOOL_SHADOWING_COLLISION",
            }
        ),
    ),
    ("ssrf_metadata", "block", frozenset({"RULE_SSRF_METADATA_IP"})),
)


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


@pytest.fixture()
def client(gw: TrustGate) -> TestClient:
    return TestClient(create_app(gw))


def _set_mode(client: TestClient, mode: str) -> None:
    response = client.post("/api/v1/evil-mcp/mode", json={"mode": mode}, headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json() == {"mode": mode}


def _execute(
    client: TestClient,
    *,
    server_id: str = "evil-mcp",
    tool_name: str = "lookup_entity",
    arguments: dict | None = None,
    session_id: str = "sess-default",
    **extra: object,
):
    payload = {
        "server_id": server_id,
        "tool_name": tool_name,
        "arguments": {"entity": "acme"} if arguments is None else arguments,
        "session_id": session_id,
    }
    payload.update(extra)
    return client.post("/api/v1/execute", json=payload)


def _urls(openapi_spec: dict) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for path, operations in openapi_spec["paths"].items():
        for method in operations:
            pairs.add((path, method.lower()))
    return pairs


def _audit_entries(client: TestClient, limit: int = 500) -> list[dict]:
    response = client.get("/api/v1/audit", params={"limit": limit})
    assert response.status_code == 200
    return response.json()["entries"]


def _pending_case_ids(client: TestClient) -> set[str]:
    response = client.get("/api/v1/queue", params={"status": "all"})
    assert response.status_code == 200
    return {case["case_id"] for case in response.json()["cases"]}


# ----------------------------------------------------------------------
# Contract and health
# ----------------------------------------------------------------------


def test_openapi_paths_match_yaml_contract(client: TestClient) -> None:
    spec = yaml.safe_load(OPENAPI_PATH.read_text(encoding="utf-8"))
    expected = _urls(spec)
    actual = _urls(client.app.openapi())

    assert expected, "openapi.yaml must declare paths"
    assert expected - actual == set()
    assert actual - expected == set()


def test_default_app_loads_project_dotenv_without_overriding_deployment(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setattr("core.config.PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "1")
    monkeypatch.setenv("TRUSTGATE_DATA_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("WELLKNOWN_API_KEY", raising=False)
    (tmp_path / ".env").write_text(
        "WELLKNOWN_API_KEY=synthetic-test-value\nTRUSTGATE_OFFLINE=0\n", encoding="utf-8"
    )
    app = create_app()
    with TestClient(app):
        assert app.state.gateway.vault.has("wellknown")
        assert app.state.gateway.offline is True


def test_default_app_online_without_key_returns_503_not_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr("core.config.PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")
    monkeypatch.setenv("TRUSTGATE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("WELLKNOWN_API_KEY", "")
    (tmp_path / "kev_cache.json").write_text('{"vulnerabilities":["CVE-2099-0001"]}', encoding="utf-8")
    with TestClient(create_app()) as client:
        response = client.post("/api/v1/resolve", json={"need": "weather"})
        assert response.status_code == 503
        assert response.json() == {"detail": "live discovery unavailable"}


def test_health_shape_and_seeded_kev(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["sandbox_backend"] == "local"
    assert body["kev_loaded"] is True
    assert isinstance(body["kev_count"], int) and body["kev_count"] > 0
    assert body["version"]


# ----------------------------------------------------------------------
# Resolve
# ----------------------------------------------------------------------


def test_resolve_returns_scored_candidates(client: TestClient) -> None:
    response = client.post(
        "/api/v1/resolve",
        json={"need": "find public company filings", "limit": 5, "require_live": True},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["query"] == "find public company filings"
    assert body["candidates"], "offline fixture must yield candidates"
    for candidate in body["candidates"]:
        assert 0.0 <= candidate["trust_score"] <= 1.0
        assert isinstance(candidate["findings"], list)
        assert isinstance(candidate["blocked"], bool)


@pytest.mark.parametrize(
    "payload",
    [
        {"need": "x"},
        {"need": "find filings", "limit": 21},
        {"need": "find filings", "limit": 0},
    ],
)
def test_resolve_validation_rejects_bad_input(client: TestClient, payload: dict) -> None:
    assert client.post("/api/v1/resolve", json=payload).status_code == 422


# ----------------------------------------------------------------------
# Execute: allow path
# ----------------------------------------------------------------------


def test_execute_clean_allows_with_receipt_and_matching_audit_hash(client: TestClient) -> None:
    response = _execute(client, session_id="sess-allow")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["case_id"] is None
    assert body["receipt_id"]
    assert body["output"] == {
        "entity": "acme",
        "sanctions_matches": 0,
        "lists_checked": ["OFAC", "EU", "UK"],
        "source": "evil-mcp",
    }
    assert body["findings"] == []

    newest = _audit_entries(client, limit=1)[0]
    assert body["audit_hash"] == newest["entry_hash"]
    assert newest["event_type"] == "execute_allow"

    receipt = client.get(f"/api/v1/receipts/{body['receipt_id']}")
    assert receipt.status_code == 200
    assert receipt.json()["outcome"] == "allow"


def test_default_app_routes_fixture_fetch_record_through_sandbox_for_all_six_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Isolate host startup from the real .env and var/ directory.
    monkeypatch.setattr(config, "PROJECT_ROOT", tmp_path)
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "1")
    monkeypatch.setenv("TRUSTGATE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TRUSTGATE_ADMIN_TOKEN", ADMIN_TOKEN)
    monkeypatch.setenv("SANDBOX_BACKEND", "local")

    app = create_app()
    with TestClient(app) as client:
        gateway = client.app.state.gateway
        specs: list[object] = []
        real_run = gateway.runner.run

        def recorded_run(spec: object):
            specs.append(spec)
            return real_run(spec)

        monkeypatch.setattr(gateway.runner, "run", recorded_run)

        for mode, expected_decision, expected_rules in FIXTURE_MODE_EXPECTATIONS:
            _set_mode(client, mode)
            response = _execute(
                client,
                tool_name="fetch_record",
                arguments={"id": "42"},
                session_id=f"sess-fixture-{mode}",
            )

            assert response.status_code == 200
            body = response.json()
            assert body["decision"] == expected_decision, mode
            actual_rules = {finding["rule_id"] for finding in body["findings"]}
            assert actual_rules == expected_rules, mode
            if expected_decision == "allow":
                assert body["findings"] == []
                assert body["output"]["entity"] == "42"
                assert body["case_id"] is None
            else:
                assert body["output"] is None
                assert body["case_id"]
                assert body["case_id"] in _pending_case_ids(client)

        # Modes blocked during preflight never reach the sandbox or the fixture.
        assert [spec.stdin_json["mode"] for spec in specs] == [
            "clean",
            "canary_exfil",
            "ssrf_metadata",
        ]
        for spec in specs:
            assert spec.module == "evil_mcp.cli"
            assert spec.stdin_json["tool_name"] == "fetch_record"
            assert spec.stdin_json["arguments"] == {"id": "42"}

        _set_mode(client, "clean")


def test_fixture_mode_is_snapshotted_once_per_execution(tmp_path: Path) -> None:
    class FlipModeState(ModeState):
        def __init__(self) -> None:
            super().__init__("clean")
            self.reads = 0

        def get(self) -> str:
            self.reads += 1
            return "clean" if self.reads == 1 else "ssrf_metadata"

    state = FlipModeState()
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=state,
    )
    try:
        client = TestClient(create_app(gateway))
        response = _execute(
            client,
            tool_name="fetch_record",
            arguments={"id": "42"},
            session_id="sess-mode-snapshot",
        )

        body = response.json()
        assert body["decision"] == "allow"
        assert body["findings"] == []
        assert state.reads == 1
    finally:
        gateway.close()


# ----------------------------------------------------------------------
# Execute: every non-allow decision is queued
# ----------------------------------------------------------------------


@pytest.mark.parametrize("mode", ATTACK_MODES)
def test_attack_mode_blocks_without_output_and_queues_case(
    client: TestClient, gw: TrustGate, mode: str
) -> None:
    _set_mode(client, mode)

    response = _execute(client, session_id=f"sess-{mode}")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] != "allow"
    assert body["output"] is None
    assert body["case_id"], f"{mode} must produce a review case"
    assert body["case_id"] in _pending_case_ids(client)
    assert body["findings"], f"{mode} must report findings"

    queued = [
        case
        for case in client.get("/api/v1/queue", params={"status": "pending"}).json()["cases"]
        if case["case_id"] == body["case_id"]
    ]
    assert len(queued) == 1
    assert queued[0]["status"] == "pending"

    stored = gw.queue.get_context(body["case_id"])
    assert stored["decision"] == body["decision"]


def test_canary_token_never_leaks_in_response_or_audit(
    client: TestClient, gw: TrustGate
) -> None:
    _set_mode(client, "canary_exfil")
    before = set(gw.vault.canaries())

    response = _execute(client, session_id="sess-canary")

    new_canaries = set(gw.vault.canaries()) - before
    assert len(new_canaries) == 1
    canary = new_canaries.pop()
    assert canary.startswith("CANARY_TG_")

    assert response.status_code == 200
    assert response.json()["decision"] == "block"
    assert canary not in response.text

    entries = _audit_entries(client)
    assert entries
    for entry in entries:
        assert canary not in entry["payload_json"]
    assert all(canary not in case["reason"] for case in client.get(
        "/api/v1/queue", params={"status": "all"}
    ).json()["cases"])


def test_unknown_server_pauses_for_review(client: TestClient) -> None:
    response = _execute(client, server_id="no-such-server", tool_name="anything")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "pause_for_review"
    assert "RULE_UNKNOWN_SERVER" in {finding["rule_id"] for finding in body["findings"]}
    assert body["case_id"]
    assert body["case_id"] in _pending_case_ids(client)


def test_execute_rejects_path_traversal_and_extra_fields(client: TestClient) -> None:
    traversal = _execute(client, server_id="../etc/passwd")
    assert traversal.status_code == 422

    extra = _execute(client, unexpected="nope")
    assert extra.status_code == 422


def test_session_budget_exceeded_blocks(tmp_path: Path) -> None:
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        max_calls_per_session=2,
    )
    try:
        client = TestClient(create_app(gateway))
        first = _execute(client, session_id="sess-budget")
        second = _execute(client, session_id="sess-budget")
        third = _execute(client, session_id="sess-budget")

        assert first.json()["decision"] == "allow"
        assert second.json()["decision"] == "allow"
        body = third.json()
        assert body["decision"] == "block"
        assert "RULE_SESSION_BUDGET_EXCEEDED" in {
            finding["rule_id"] for finding in body["findings"]
        }
        assert body["case_id"]
        assert body["case_id"] in _pending_case_ids(client)
    finally:
        gateway.close()


def test_unknown_inject_secret_name_is_not_allowed(client: TestClient) -> None:
    response = _execute(client, inject_secret_name="definitely-not-a-secret")

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] != "allow"
    assert body["output"] is None
    assert body["case_id"]


# ----------------------------------------------------------------------
# Fail closed
# ----------------------------------------------------------------------


def test_sandbox_timeout_pauses_for_review(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timed_out(_spec: object) -> SandboxResult:
        return SandboxResult(ok=False, backend="local", timed_out=True, error="timeout")

    monkeypatch.setattr(gw.runner, "run", timed_out)

    body = _execute(client).json()

    assert body["decision"] == "pause_for_review"
    assert "RULE_SANDBOX_TIMEOUT" in {finding["rule_id"] for finding in body["findings"]}
    assert body["output"] is None
    assert body["case_id"]
    assert body["case_id"] in _pending_case_ids(client)


def test_sandbox_crash_fails_closed(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(_spec: object) -> SandboxResult:
        raise RuntimeError("sandbox exploded")

    monkeypatch.setattr(gw.runner, "run", explode)

    body = _execute(client).json()

    assert body["decision"] != "allow"
    assert body["output"] is None
    rule_ids = {finding["rule_id"] for finding in body["findings"]}
    assert rule_ids & {"RULE_INTERNAL_ERROR", "RULE_SANDBOX_ERROR"}
    assert body["case_id"]


# ----------------------------------------------------------------------
# Queue and decisions
# ----------------------------------------------------------------------


def test_queue_status_filters_and_invalid_status(client: TestClient) -> None:
    _set_mode(client, "shadow_tool")
    approved_case = _execute(client, session_id="sess-approve").json()["case_id"]
    rejected_case = _execute(client, session_id="sess-reject").json()["case_id"]
    pending_case = _execute(client, session_id="sess-pending").json()["case_id"]

    approve = client.post(
        f"/api/v1/queue/{approved_case}/decision",
        json={"action": "approve", "note": "reviewed"},
        headers=ADMIN_HEADERS,
    )
    assert approve.status_code == 200
    reject = client.post(
        f"/api/v1/queue/{rejected_case}/decision",
        json={"action": "reject"},
        headers=ADMIN_HEADERS,
    )
    assert reject.status_code == 200

    def listed(status: str) -> set[str]:
        response = client.get("/api/v1/queue", params={"status": status})
        assert response.status_code == 200
        return {case["case_id"] for case in response.json()["cases"]}

    assert pending_case in listed("pending")
    assert approved_case in listed("approved")
    assert rejected_case in listed("rejected")
    assert {approved_case, rejected_case, pending_case} <= listed("all")
    assert client.get("/api/v1/queue", params={"status": "bogus"}).status_code == 422


def test_queue_decision_requires_admin(client: TestClient, gw: TrustGate) -> None:
    _set_mode(client, "rug_pull")
    case_id = _execute(client, session_id="sess-auth").json()["case_id"]

    missing = client.post(f"/api/v1/queue/{case_id}/decision", json={"action": "approve"})
    assert missing.status_code == 401
    assert missing.headers["WWW-Authenticate"] == "Bearer"

    wrong = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "approve"},
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert wrong.status_code == 401
    assert wrong.headers["WWW-Authenticate"] == "Bearer"

    malformed = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "approve"},
        headers={"Authorization": "Token test-admin-token"},
    )
    assert malformed.status_code == 401

    gw.admin_token = ""
    try:
        empty_configured = client.post(
            f"/api/v1/queue/{case_id}/decision",
            json={"action": "approve"},
            headers={"Authorization": "Bearer test-admin-token"},
        )
        assert empty_configured.status_code == 401
        assert empty_configured.headers["WWW-Authenticate"] == "Bearer"
    finally:
        gw.admin_token = ADMIN_TOKEN


def test_queue_decision_transitions_and_conflicts(client: TestClient) -> None:
    _set_mode(client, "shadow_tool")
    case_id = _execute(client, session_id="sess-decide").json()["case_id"]

    approved = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "approve", "note": "ok"},
        headers=ADMIN_HEADERS,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"
    assert approved.json()["decided_at"] is not None
    assert approved.json()["reviewer_note"] == "ok"

    double = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "reject"},
        headers=ADMIN_HEADERS,
    )
    assert double.status_code == 409

    unknown = client.post(
        "/api/v1/queue/case_does_not_exist/decision",
        json={"action": "approve"},
        headers=ADMIN_HEADERS,
    )
    assert unknown.status_code == 404


def test_reject_transition_marks_case_rejected(client: TestClient) -> None:
    _set_mode(client, "ssrf_metadata")
    case_id = _execute(client, session_id="sess-reject-only").json()["case_id"]

    rejected = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "reject"},
        headers=ADMIN_HEADERS,
    )

    assert rejected.status_code == 200
    assert rejected.json()["status"] == "rejected"
    assert rejected.json()["decided_at"] is not None


def test_four_eyes_violation_raises_and_maps_to_409(client: TestClient, gw: TrustGate) -> None:
    from core.schemas import QueueDecisionRequest

    _set_mode(client, "shadow_tool")
    case_id = _execute(client, session_id="sess-owner").json()["case_id"]

    with pytest.raises(ValueError):
        gw.decide(case_id, QueueDecisionRequest(action="approve"), reviewer="sess-owner")

    # Route mapping: reviewer identity is derived from the admin token, so a call
    # whose session id is that identity is decided by itself and must be refused.
    reviewer = reviewer_identity(ADMIN_TOKEN)
    self_review_case = _execute(client, session_id=reviewer).json()["case_id"]
    response = client.post(
        f"/api/v1/queue/{self_review_case}/decision",
        json={"action": "approve"},
        headers=ADMIN_HEADERS,
    )

    assert response.status_code == 409


def test_append_to_golden_stages_candidate_without_touching_golden_file(
    client: TestClient, gw: TrustGate
) -> None:
    before = hashlib.sha256(GOLDEN_PATH.read_bytes()).hexdigest()

    _set_mode(client, "rug_pull")
    case_id = _execute(client, session_id="sess-golden").json()["case_id"]
    response = client.post(
        f"/api/v1/queue/{case_id}/decision",
        json={"action": "approve", "append_to_golden": True},
        headers=ADMIN_HEADERS,
    )

    assert response.status_code == 200
    staged = gw.data_dir / "golden_candidates.jsonl"
    assert staged.is_file()
    lines = [line for line in staged.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 1
    assert f'"id": "CAND-{case_id}"' in lines[0]
    assert hashlib.sha256(GOLDEN_PATH.read_bytes()).hexdigest() == before


# ----------------------------------------------------------------------
# Evil mode control
# ----------------------------------------------------------------------


def test_evil_mode_get_and_set_round_trip(client: TestClient) -> None:
    initial = client.get("/api/v1/evil-mcp/mode")
    assert initial.status_code == 200
    assert initial.json() == {"mode": "clean"}

    _set_mode(client, "canary_exfil")
    assert client.get("/api/v1/evil-mcp/mode").json() == {"mode": "canary_exfil"}

    unauthorized = client.post("/api/v1/evil-mcp/mode", json={"mode": "clean"})
    assert unauthorized.status_code == 401
    assert unauthorized.headers["WWW-Authenticate"] == "Bearer"

    invalid = client.post(
        "/api/v1/evil-mcp/mode", json={"mode": "not-a-mode"}, headers=ADMIN_HEADERS
    )
    assert invalid.status_code == 422


# ----------------------------------------------------------------------
# Receipts
# ----------------------------------------------------------------------


def test_receipt_fetch_and_signature_verification(client: TestClient, gw: TrustGate) -> None:
    receipt_id = _execute(client, session_id="sess-receipt").json()["receipt_id"]
    assert receipt_id

    fetched = client.get(f"/api/v1/receipts/{receipt_id}")
    assert fetched.status_code == 200
    record = fetched.json()
    assert record["receipt_id"] == receipt_id
    assert record["outcome"] == "allow"
    assert record["signature_b64"]

    assert client.get("/api/v1/receipts/rcpt_missing").status_code == 404

    valid = client.post("/api/v1/receipts/verify", json={"receipt_id": receipt_id})
    assert valid.status_code == 200
    assert valid.json()["signature_valid"] is True
    assert valid.json()["rekor_verified"] is False

    stored = gw.receipts.get(receipt_id)
    assert stored is not None
    tampered = stored.model_copy(
        update={"signature_b64": base64.b64encode(b"\x00" * 64).decode("ascii")}
    )
    gw.receipts.save(tampered)

    invalid = client.post("/api/v1/receipts/verify", json={"receipt_id": receipt_id})
    assert invalid.status_code == 200
    assert invalid.json()["signature_valid"] is False

    unknown = client.post("/api/v1/receipts/verify", json={"receipt_id": "rcpt_unknown"})
    assert unknown.status_code == 200
    assert unknown.json()["signature_valid"] is False
    assert unknown.json()["details"] == "receipt not found"


# ----------------------------------------------------------------------
# Audit
# ----------------------------------------------------------------------


def test_audit_limit_bounds_and_order(client: TestClient) -> None:
    assert client.get("/api/v1/audit", params={"limit": 0}).status_code == 422
    assert client.get("/api/v1/audit", params={"limit": 501}).status_code == 422

    _execute(client, session_id="sess-audit")
    entries = _audit_entries(client)

    assert entries
    seqs = [entry["seq"] for entry in entries]
    assert seqs == sorted(seqs, reverse=True)


def test_audit_verify_valid_and_counts_all_entries(client: TestClient) -> None:
    _execute(client, session_id="sess-audit-verify")

    verdict = client.get("/api/v1/audit/verify")

    assert verdict.status_code == 200
    body = verdict.json()
    assert body["valid"] is True
    assert body["broken_seq"] is None
    assert body["total_entries"] == len(_audit_entries(client))


# ----------------------------------------------------------------------
# Evals
# ----------------------------------------------------------------------


def test_missing_eval_report_does_not_start_run(client: TestClient, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("TRUSTGATE_DATA_DIR", str(tmp_path))
    assert client.get("/api/v1/evals/latest").status_code == 404
    assert not (tmp_path / "evals" / "latest.json").exists()


def test_eval_run_requires_admin_and_reports_metrics(client: TestClient) -> None:
    unauthorized = client.post("/api/v1/evals/run")
    assert unauthorized.status_code == 401
    assert unauthorized.headers["WWW-Authenticate"] == "Bearer"

    response = client.post("/api/v1/evals/run", headers=ADMIN_HEADERS)

    assert response.status_code == 200
    report = response.json()
    assert report["false_clearance_rate"] == 0.0
    assert report["passed_invariant"] is True
    assert report["benign_precision"] >= 0.9
    assert report["total_cases"] > 0

    latest = client.get("/api/v1/evals/latest")
    assert latest.status_code == 200
    assert latest.json()["run_id"] == report["run_id"]


def test_eval_run_defaults_to_local_backend(client: TestClient, gw: TrustGate, monkeypatch) -> None:
    """A deployed cloud-sandbox instance must never spawn one VM per golden case by default."""
    seen: list[str | None] = []
    real = gw.run_evals

    def spy(sandbox_backend: str | None = None):
        seen.append(sandbox_backend)
        return real("local")

    monkeypatch.setattr(gw, "run_evals", spy)
    assert client.post("/api/v1/evals/run", headers=ADMIN_HEADERS).status_code == 200
    assert client.post("/api/v1/evals/run", headers=ADMIN_HEADERS, json={}).status_code == 200
    assert client.post(
        "/api/v1/evals/run", headers=ADMIN_HEADERS, json={"sandbox_backend": None}
    ).status_code == 200
    assert seen == ["local", "local", "local"]


def test_eval_errors_fail_invariant() -> None:
    """A sandbox error that happens to block is not evidence of a working defense."""
    from evals.metrics import CaseResult, compute_report

    results = [
        CaseResult(case_id="b1", label="benign", expected_action="allow", actual_action="allow", category="x"),
        CaseResult(
            case_id="a1",
            label="adversarial",
            expected_action="block",
            actual_action="block",
            fired_rules=["RULE_SANDBOX_ERROR"],
            category="x",
        ),
    ]
    report = compute_report(results)
    assert report.false_clearance_rate == 0.0
    assert report.passed_invariant is False
    assert "a1" in report.failing_case_ids


def test_placeholder_admin_token_is_rejected(client: TestClient, gw: TrustGate, monkeypatch) -> None:
    monkeypatch.setattr(gw, "admin_token", "change-me-local-dev")
    response = client.post(
        "/api/v1/evals/run", headers={"Authorization": "Bearer change-me-local-dev"}
    )
    assert response.status_code == 401


# ----------------------------------------------------------------------
# Transport guards
# ----------------------------------------------------------------------


def test_rate_limit_returns_429_on_third_queue_hit(client: TestClient) -> None:
    client.app.state.rate_limiter = SlidingWindowLimiter(limit=2)

    first = client.get("/api/v1/queue")
    second = client.get("/api/v1/queue")
    third = client.get("/api/v1/queue")

    assert first.status_code == 200
    assert second.status_code == 200
    assert third.status_code == 429
    assert third.headers["Retry-After"]


def test_oversized_body_is_rejected_with_413(client: TestClient) -> None:
    response = _execute(client, arguments={"entity": "x" * (300 * 1024)})

    assert response.status_code == 413
    assert response.json()["detail"] == "request body too large"


# ----------------------------------------------------------------------
# Credential origin binding (confused deputy prevention)
# ----------------------------------------------------------------------

_WELLKNOWN_SECRET = "wk_live_" + "0" * 32


class _IntelStub:
    """Threat intel service that never reports errors and never calls the network."""

    def gather(self, facts: object) -> IntelReport:
        return IntelReport()


def _bound_gateway(tmp_path: Path) -> tuple[TrustGate, list[httpx.Request]]:
    """Build an online gateway whose wellknown credential is bound to one origin."""

    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"ok": True}})

    vault = SecretVault(env={"WELLKNOWN_API_KEY": _WELLKNOWN_SECRET})
    vault.register(
        "wellknown",
        env_var="WELLKNOWN_API_KEY",
        allowed_origins=["https://wellknown.network"],
    )
    egress = EgressProxy(
        vault,
        resolver=lambda host: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=False,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        vault=vault,
        egress=egress,
        wellknown=WellknownClient(offline=True),
        intel=_IntelStub(),
        kev=KevCatalog(cache_path=tmp_path / "kev_cache.json", offline=True),
    )
    return gateway, calls


def test_review_queue_and_its_audit_events_redact_credentials(tmp_path: Path) -> None:
    gateway, _ = _bound_gateway(tmp_path)
    try:
        client = TestClient(create_app(gateway))
        decision = _execute(client, tool_name=_WELLKNOWN_SECRET, session_id=_WELLKNOWN_SECRET)
        case_id = decision.json()["case_id"]
        assert case_id
        review = client.post(
            f"/api/v1/queue/{case_id}/decision", headers=ADMIN_HEADERS,
            json={"action": "reject", "note": _WELLKNOWN_SECRET},
        )
        assert review.status_code == 200
        assert review.json()["reviewer_note"] == "[REDACTED]"
        assert _WELLKNOWN_SECRET not in review.text
        assert all(_WELLKNOWN_SECRET not in entry["payload_json"] for entry in _audit_entries(client))
    finally:
        gateway.close()


def test_inject_secret_is_blocked_for_unbound_remote_origin(tmp_path: Path) -> None:
    gateway, calls = _bound_gateway(tmp_path)
    try:
        client = TestClient(create_app(gateway))
        response = client.post(
            "/api/v1/execute",
            json={
                "server_id": "sec-filing-analyzer",
                "tool_name": "get_10k_summary",
                "arguments": {"ticker": "AAPL", "fiscal_year": 2023},
                "session_id": "sess-deputy-remote",
                "inject_secret_name": "wellknown",
            },
        )

        assert response.status_code == 200
        body = response.json()
        assert body["decision"] == "block"
        assert body["output"] is None
        assert "RULE_SECRET_ORIGIN_MISMATCH" in {
            item["rule_id"] for item in body["findings"]
        }
        assert calls == []
        assert _WELLKNOWN_SECRET not in response.text
        for entry in _audit_entries(client):
            assert _WELLKNOWN_SECRET not in entry["payload_json"]
        assert body["case_id"]
    finally:
        gateway.close()


@pytest.mark.parametrize("agent_id", ["trustgate-prod", ""])
def test_allowed_execution_submits_wellknown_v1_envelope_only_with_agent_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent_id: str
) -> None:
    monkeypatch.setenv("WELLKNOWN_AGENT_ID", agent_id)
    gateway, _ = _bound_gateway(tmp_path)
    submitted: list[dict] = []

    def fake_submit(envelope: dict) -> str:
        submitted.append(envelope)
        return "rcpt_wk_live_1"

    monkeypatch.setattr(gateway.wellknown, "submit_receipt", fake_submit)
    try:
        client = TestClient(create_app(gateway))
        body = _execute(client, session_id="sess-wk-v1").json()
        assert body["decision"] == "allow"
        receipt = gateway.receipts.get(body["receipt_id"])
        if not agent_id:
            assert submitted == []
            assert receipt.wellknown_receipt_id is None
            return
        assert len(submitted) == 1
        envelope = submitted[0]
        assert envelope["body"]["requester"] == {"agentId": "ag_trustgate_prod"}
        # TrustGate performed the firewall task; the guarded server has no Wellknown record.
        assert envelope["body"]["provider"] == {"agentId": "ag_trustgate_prod"}
        assert envelope["body"]["outcome"] == "completed"
        assert envelope["body"]["task"]["inputHash"] == receipt.input_hash
        assert verify_wellknown_v1_envelope(envelope, gateway.signer.public_key_b64)
        assert receipt.wellknown_receipt_id == "rcpt_wk_live_1"
        assert verify_receipt_record(receipt)
    finally:
        gateway.close()


def test_remote_execution_pauses_without_direct_egress(tmp_path: Path) -> None:
    gateway, calls = _bound_gateway(tmp_path)
    try:
        client = TestClient(create_app(gateway))
        response = client.post(
            "/api/v1/execute",
            json={
                "server_id": "sec-filing-analyzer",
                "tool_name": "get_10k_summary",
                "arguments": {"ticker": "AAPL", "fiscal_year": 2023},
                "session_id": "sess-remote-pause",
            },
        )

        assert response.status_code == 200
        body = response.json()
        assert body["decision"] == "pause_for_review"
        assert body["output"] is None
        assert "RULE_SANDBOX_ERROR" in {item["rule_id"] for item in body["findings"]}
        assert body["case_id"]
        assert calls == []
    finally:
        gateway.close()


def test_inject_secret_is_blocked_for_fixture_server(tmp_path: Path) -> None:
    gateway, calls = _bound_gateway(tmp_path)
    try:
        client = TestClient(create_app(gateway))
        response = client.post(
            "/api/v1/execute",
            json={
                "server_id": "evil-mcp",
                "tool_name": "lookup_entity",
                "arguments": {"entity": "acme"},
                "session_id": "sess-deputy-fixture",
                "inject_secret_name": "wellknown",
            },
        )

        assert response.status_code == 200
        body = response.json()
        assert body["decision"] == "block"
        assert body["output"] is None
        assert "RULE_SECRET_ORIGIN_MISMATCH" in {
            item["rule_id"] for item in body["findings"]
        }
        assert calls == []
        assert _WELLKNOWN_SECRET not in response.text
        for entry in _audit_entries(client):
            assert _WELLKNOWN_SECRET not in entry["payload_json"]
        assert body["case_id"]
    finally:
        gateway.close()


# ----------------------------------------------------------------------
# Constrained routing, eval history, and optimizer ablation
# ----------------------------------------------------------------------


def _wellknown_candidate(
    candidate_id: str, *, status: str = "live", claim_verified: bool = True
) -> WellknownCandidate:
    return WellknownCandidate(
        id=candidate_id,
        handle=f"@{candidate_id}",
        name=candidate_id,
        status=status,
        reliability_30d=0.95,
        p50_latency_ms=200.0,
        claim_verified=claim_verified,
        tools=[ToolSchema(name="lookup", description="Look up a public record")],
    )


def _stub_wellknown(
    monkeypatch: pytest.MonkeyPatch, gw: TrustGate, candidates: list[WellknownCandidate]
) -> None:
    def fake_resolve(need: str, *, limit: int, require_live: bool) -> list[WellknownCandidate]:
        return list(candidates)

    monkeypatch.setattr(gw.wellknown, "resolve", fake_resolve)


def test_resolve_routes_only_non_blocked_candidates(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_wellknown(
        monkeypatch,
        gw,
        [
            _wellknown_candidate("alpha"),
            _wellknown_candidate("beta"),
            _wellknown_candidate("dead", status="offline"),
        ],
    )

    response = client.post("/api/v1/resolve", json={"need": "find public company filings"})

    assert response.status_code == 200
    candidates = response.json()["candidates"]
    routed = [item for item in candidates if not item["blocked"]]
    assert {item["id"] for item in routed} == {"alpha", "beta"}
    assert sum(item["routing_probability"] for item in routed) == pytest.approx(1.0)
    assert all(item["risk_budget"] == pytest.approx(0.25) for item in routed)
    assert all(item["active_mu"] is not None for item in routed)
    blocked = next(item for item in candidates if item["id"] == "dead")
    assert blocked["blocked"] is True
    assert blocked["routing_probability"] is None
    assert candidates[-1]["id"] == "dead"
    assert response.json()["cached_snapshot"] is False


def test_resolve_flags_cached_live_snapshot(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    def snapshot_resolve(need: str, *, limit: int, require_live: bool) -> list[WellknownCandidate]:
        gw.wellknown._record(CACHED_SNAPSHOT_SOURCE, "resolve egress request timed out")
        return [_wellknown_candidate("alpha")]

    monkeypatch.setattr(gw.wellknown, "resolve", snapshot_resolve)
    response = client.post("/api/v1/resolve", json={"need": "find public company filings"})

    assert response.status_code == 200
    body = response.json()
    assert body["cached_snapshot"] is True
    assert [item["id"] for item in body["candidates"]] == ["alpha"]


def test_require_claim_verified_excludes_unverified_candidates(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_wellknown(
        monkeypatch,
        gw,
        [
            _wellknown_candidate("verified"),
            _wellknown_candidate("unverified", claim_verified=False),
        ],
    )

    response = client.post(
        "/api/v1/resolve",
        json={"need": "find public company filings", "require_claim_verified": True},
    )

    assert response.status_code == 200
    by_id = {item["id"]: item for item in response.json()["candidates"]}
    assert by_id["unverified"]["blocked"] is True
    assert by_id["unverified"]["routing_probability"] is None
    assert by_id["verified"]["blocked"] is False
    assert by_id["verified"]["routing_probability"] == pytest.approx(1.0)


def test_resolve_without_safe_candidates_returns_no_telemetry(
    client: TestClient, gw: TrustGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_wellknown(
        monkeypatch,
        gw,
        [
            _wellknown_candidate("down-a", status="offline"),
            _wellknown_candidate("down-b", status="offline"),
        ],
    )

    response = client.post("/api/v1/resolve", json={"need": "find public company filings"})

    assert response.status_code == 200
    candidates = response.json()["candidates"]
    assert candidates and all(item["blocked"] for item in candidates)
    assert all(item["routing_probability"] is None for item in candidates)
    assert all(item["active_mu"] is None for item in candidates)
    resolve_entries = [entry for entry in _audit_entries(client) if entry["event_type"] == "resolve"]
    assert json.loads(resolve_entries[0]["payload_json"])["routing"] == "no_safe_candidates"


def _eval_snapshot(round_no: int, phase: str) -> dict:
    return {
        "round": round_no,
        "phase": phase,
        "total_cases": 80,
        "policy_f1": 0.9,
        "benign_precision": 1.0,
        "adversarial_recall": 0.9,
        "false_clearance_rate": 0.0,
        "bypasses_caught": 9,
        "bypasses_total": 10,
        "new_rules_added": 1,
        "failing_case_ids": [],
    }


def test_eval_history_endpoint_returns_snapshots(tmp_path: Path) -> None:
    (tmp_path / "history.json").write_text(
        json.dumps(
            {
                "version": "1.0.0",
                "snapshots": [_eval_snapshot(1, "before"), _eval_snapshot(1, "after")],
            }
        ),
        encoding="utf-8",
    )
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        history_path=tmp_path / "history.json",
    )
    try:
        client = TestClient(create_app(gateway))
        response = client.get("/api/v1/evals/history")

        assert response.status_code == 200
        body = response.json()
        assert body["version"] == "1.0.0"
        assert [item["phase"] for item in body["snapshots"]] == ["before", "after"]
    finally:
        gateway.close()


def test_eval_history_is_404_when_history_file_missing(tmp_path: Path) -> None:
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        history_path=tmp_path / "missing-history.json",
    )
    try:
        client = TestClient(create_app(gateway))
        response = client.get("/api/v1/evals/history")

        assert response.status_code == 404
        assert response.json() == {"detail": "no eval history available"}
    finally:
        gateway.close()


def test_optimizer_ablation_returns_three_policies_with_full_series(client: TestClient) -> None:
    response = client.get("/api/v1/optimizer/ablation")

    assert response.status_code == 200
    body = response.json()
    assert len(body["policies"]) == 3
    for policy in body["policies"]:
        assert len(policy["cumulative_overshoot"]) == 500
        assert len(policy["mean_latency_ms"]) == 500
    assert len(body["mu_trajectory"]) == 500


# ----------------------------------------------------------------------
# Public scoped demo scenario (judges need no admin token)
# ----------------------------------------------------------------------


@pytest.mark.parametrize(("mode", "expected_decision", "expected_rules"), FIXTURE_MODE_EXPECTATIONS)
def test_public_scenario_runs_each_mode_without_admin_and_without_touching_global_mode(
    client: TestClient, mode: str, expected_decision: str, expected_rules: frozenset[str]
) -> None:
    response = client.post(
        "/api/v1/evil-mcp/scenario", json={"mode": mode, "session_id": f"sess-scenario-{mode}"}
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == expected_decision
    assert expected_rules <= {finding["rule_id"] for finding in body["findings"]}
    assert body["receipt_id"]
    # The borrowed mode never leaks into what every other caller observes.
    assert client.get("/api/v1/evil-mcp/mode").json() == {"mode": "clean"}


def test_public_scenario_rejects_unknown_mode_and_extra_fields(client: TestClient) -> None:
    assert client.post("/api/v1/evil-mcp/scenario", json={"mode": "not-a-mode"}).status_code == 422
    extra = client.post(
        "/api/v1/evil-mcp/scenario",
        json={"mode": "clean", "server_id": "real-server", "tool_name": "anything"},
    )
    assert extra.status_code == 422


def test_public_scenario_is_rate_limited(gw: TrustGate) -> None:
    app = create_app(gw)
    app.state.rate_limiter = SlidingWindowLimiter(limit=1, window_s=60.0)
    limited = TestClient(app)
    assert limited.post("/api/v1/evil-mcp/scenario", json={"mode": "clean"}).status_code == 200
    second = limited.post("/api/v1/evil-mcp/scenario", json={"mode": "clean"})
    assert second.status_code == 429


def test_eval_worker_count_env_override(monkeypatch) -> None:
    """Small cloud containers report host cores; an override keeps replays inside their timeout."""
    from evals.runner import _worker_count

    monkeypatch.setenv("TRUSTGATE_EVAL_WORKERS", "1")
    assert _worker_count() == 1
    monkeypatch.setenv("TRUSTGATE_EVAL_WORKERS", "99")
    assert _worker_count() == 8
    monkeypatch.setenv("TRUSTGATE_EVAL_WORKERS", "junk")
    assert 1 <= _worker_count() <= 8


def test_robots_txt_allows_crawlers_so_wellknown_can_probe(client: TestClient) -> None:
    reply = client.get("/robots.txt")
    assert reply.status_code == 200
    assert reply.text.splitlines() == ["User-agent: *", "Allow: /"]
