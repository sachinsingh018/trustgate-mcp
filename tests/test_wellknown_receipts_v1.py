"""Wellknown v1 signed task receipts: envelope shape, hex-digest Ed25519 signing, submit and verify."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.egress import EgressProxy
from core.receipts import (
    DEFAULT_WELLKNOWN_AGENT_ID,
    ReceiptSigner,
    verify_receipt_record,
    verify_wellknown_v1_envelope,
)
from core.vault import SecretVault
from intel.wellknown import WellknownClient

_ORIGIN = "https://wellknown.test"
_BASE_URL = f"{_ORIGIN}/api/v1"


def _fake_key() -> str:
    return "wk_live_" + "0" * 32


def _signed(signer: ReceiptSigner, outcome: str = "allow", **kwargs: object) -> tuple[object, dict]:
    record = signer.sign({"tool": "fetch_record", "id": 7}, {"rows": ["é", 1]}, outcome)
    envelope = signer.to_wellknown_v1_envelope(
        record,
        description="TrustGate firewall verdict for fetch_record on evil-mcp",
        provider_agent_id="evil-mcp",
        **kwargs,
    )
    return record, envelope


def test_envelope_matches_wellknown_v1_body_spec(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WELLKNOWN_AGENT_ID", "trustgate-prod")
    signer = ReceiptSigner()
    record, envelope = _signed(signer)

    assert set(envelope) == {"body", "requesterSignature"}
    body = envelope["body"]
    assert set(body) == {
        "version",
        "nonce",
        "task",
        "requester",
        "provider",
        "timeline",
        "outcome",
    }
    assert body["version"] == "1"
    assert re.fullmatch(r"[0-9a-f]{8,}", body["nonce"])
    assert body["task"] == {
        "description": "TrustGate firewall verdict for fetch_record on evil-mcp",
        "capability": "security.mcp-firewall",
        "inputHash": record.input_hash,
        "outputHash": record.output_hash,
    }
    assert body["task"]["inputHash"].startswith("sha256:")
    assert body["requester"] == {"agentId": "ag_trustgate_prod"}
    assert body["provider"] == {"agentId": "ag_evil_mcp"}
    assert body["timeline"] == {
        "requestedAt": record.created_at,
        "acceptedAt": record.created_at,
        "completedAt": record.created_at,
    }
    assert body["outcome"] == "completed"


def test_requester_falls_back_without_env_and_nonces_are_fresh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WELLKNOWN_AGENT_ID", raising=False)
    signer = ReceiptSigner()
    _record, first = _signed(signer)
    _record, second = _signed(signer)
    assert first["body"]["requester"] == {"agentId": DEFAULT_WELLKNOWN_AGENT_ID}
    assert first["body"]["requester"]["agentId"].startswith("ag_")
    assert first["body"]["nonce"] != second["body"]["nonce"]


def test_existing_ag_prefix_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WELLKNOWN_AGENT_ID", "ag_claimed123")
    signer = ReceiptSigner()
    record = signer.sign({"tool": "fetch_record", "id": 7}, {"rows": ["é", 1]}, "allow")
    env = signer.to_wellknown_v1_envelope(
        record,
        description="TrustGate firewall verdict",
        provider_agent_id="ag_prov999",
    )
    assert env["body"]["requester"] == {"agentId": "ag_claimed123"}
    assert env["body"]["provider"] == {"agentId": "ag_prov999"}


@pytest.mark.parametrize(
    ("verdict", "outcome"),
    [("allow", "completed"), ("block", "cancelled"), ("pause_for_review", "disputed"), ("weird", "failed")],
)
def test_trustgate_verdicts_map_to_wellknown_outcomes(verdict: str, outcome: str) -> None:
    _record, envelope = _signed(ReceiptSigner(), verdict)
    assert envelope["body"]["outcome"] == outcome


def test_signature_is_unpadded_base64url_over_ascii_hex_digest_of_canonical_body() -> None:
    signer = ReceiptSigner()
    _record, envelope = _signed(signer)
    signature_text = envelope["requesterSignature"]
    assert "=" not in signature_text
    assert re.fullmatch(r"[A-Za-z0-9_-]+", signature_text)
    signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
    assert len(signature) == 64

    canonical = json.dumps(
        envelope["body"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest_hex = hashlib.sha256(canonical).hexdigest()
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(signer.public_key_b64))
    public_key.verify(signature, digest_hex.encode("ascii"))
    assert verify_wellknown_v1_envelope(envelope, signer.public_key_b64) is True


def test_one_byte_tamper_or_wrong_key_breaks_v1_signature() -> None:
    signer = ReceiptSigner()
    _record, envelope = _signed(signer)

    tampered = copy.deepcopy(envelope)
    tampered["body"]["outcome"] = "disputed"
    assert verify_wellknown_v1_envelope(tampered, signer.public_key_b64) is False

    flipped = copy.deepcopy(envelope)
    last = flipped["body"]["task"]["outputHash"][-1]
    flipped["body"]["task"]["outputHash"] = flipped["body"]["task"]["outputHash"][:-1] + ("0" if last != "0" else "1")
    assert verify_wellknown_v1_envelope(flipped, signer.public_key_b64) is False

    padded = dict(envelope, requesterSignature=envelope["requesterSignature"] + "=")
    assert verify_wellknown_v1_envelope(padded, signer.public_key_b64) is False

    extra = copy.deepcopy(envelope)
    extra["body"]["injected"] = True
    assert verify_wellknown_v1_envelope(extra, signer.public_key_b64) is False

    assert verify_wellknown_v1_envelope(envelope, ReceiptSigner().public_key_b64) is False


def test_local_receipt_signature_stays_backwards_compatible() -> None:
    signer = ReceiptSigner()
    record, _envelope = _signed(signer)
    assert verify_receipt_record(record) is True
    assert base64.b64decode(record.signature_b64)
    with pytest.raises(ValueError):
        ReceiptSigner().to_wellknown_v1_envelope(
            record, description="x", provider_agent_id="evil-mcp"
        )


def _client(handler: object) -> WellknownClient:
    vault = SecretVault(env={"WELLKNOWN_API_KEY": _fake_key()})
    vault.register("wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=[_ORIGIN])
    egress = EgressProxy(
        vault,
        resolver=lambda host: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    return WellknownClient(base_url=_BASE_URL, egress=egress)


def test_submit_posts_v1_envelope_to_receipts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, request=request, json={"id": "rcpt_wk_1"})

    _record, envelope = _signed(ReceiptSigner())
    assert _client(handler).submit_receipt(envelope) == "rcpt_wk_1"
    assert seen[0].method == "POST"
    assert seen[0].url.path == "/api/v1/receipts"
    assert seen[0].headers["authorization"] == f"Bearer {_fake_key()}"
    assert json.loads(seen[0].content) == envelope


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (200, {"valid": True}, True),
        (200, {"data": {"verified": True}}, True),
        (200, {"valid": False}, False),
        (200, {"valid": "yes"}, False),
        (200, ["valid"], False),
        (500, {"error": "internal"}, False),
    ],
)
def test_remote_verify_is_strict_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch, status: int, payload: object, expected: bool
) -> None:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, request=request, json=payload)

    _record, envelope = _signed(ReceiptSigner())
    client = _client(handler)
    assert client.verify_receipt_remote(envelope) is expected
    assert seen[0].url.path == "/api/v1/receipts/verify"
    assert json.loads(seen[0].content) == envelope
    if not expected and status == 500:
        assert client.last_source == "unavailable"


def test_remote_verify_offline_returns_false() -> None:
    _record, envelope = _signed(ReceiptSigner())
    assert WellknownClient(offline=True).verify_receipt_remote(envelope) is False


def test_gateway_names_trustgate_as_provider_of_the_firewall_receipt(tmp_path, monkeypatch) -> None:
    """Regression: the guarded server (e.g. evil-mcp) has no Wellknown record, so naming it as
    provider got every live receipt rejected with 422 unknown_provider."""
    import dataclasses

    from core.gateway import TrustGate
    from core.schemas import ExecuteRequest
    from evil_mcp.modes import ModeState

    gw = TrustGate(data_dir=tmp_path, offline=True, admin_token="t" * 24, mode_state=ModeState("clean"))
    try:
        gw.settings = dataclasses.replace(gw.settings, wellknown_agent_id="ag_trustgate1")
        gw.offline = False
        sent: list[dict] = []
        monkeypatch.setattr(gw.wellknown, "submit_receipt", lambda env: sent.append(env) or "rc_1")
        resp = gw.execute(
            ExecuteRequest(server_id="evil-mcp", tool_name="fetch_record", arguments={"id": "42"}, session_id="s")
        )
        assert resp.decision == "allow"
        assert len(sent) == 1
        body = sent[0]["body"]
        assert body["provider"] == {"agentId": "ag_trustgate1"}
        assert body["requester"] == {"agentId": "ag_trustgate1"}
        assert "evil-mcp" in body["task"]["description"]
    finally:
        gw.close()
