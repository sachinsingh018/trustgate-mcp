"""Host-only registration of the effective admin token and receipt signing key."""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.gateway import TrustGate
from core.receipts import ReceiptSigner
from core.schemas import ExecuteRequest, QueueDecisionRequest
from core.vault import REDACTED, SecretVault
from evil_mcp.modes import ModeState

_ADMIN_TOKEN = "fake-explicit-admin-token-123"
_SESSION_ID = "sess-redaction"


@pytest.fixture()
def gateway(tmp_path: Path) -> Iterator[TrustGate]:
    gate = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=_ADMIN_TOKEN,
        mode_state=ModeState("clean"),
    )
    try:
        yield gate
    finally:
        gate.close()


def test_explicit_admin_token_is_host_only_and_redacted(gateway: TrustGate) -> None:
    assert gateway.admin_token == _ADMIN_TOKEN
    assert _ADMIN_TOKEN in gateway.vault.secret_values()
    assert gateway.vault.has("admin_token") is False
    assert "effective_admin_token" not in gateway.vault.names()

    redacted = gateway.vault.redact(f"x {_ADMIN_TOKEN} y")

    assert _ADMIN_TOKEN not in redacted
    assert redacted == f"x {REDACTED} y"
    assert _ADMIN_TOKEN not in repr(gateway.vault)
    assert _ADMIN_TOKEN not in str(gateway.vault)


def test_generated_receipt_signing_key_is_registered_and_redacted(
    gateway: TrustGate,
) -> None:
    private_key_b64 = gateway.signer.private_key_b64()

    assert len(base64.b64decode(private_key_b64, validate=True)) == 32
    assert private_key_b64 in gateway.vault.secret_values()
    assert "effective_receipt_signing_key" not in gateway.vault.names()

    redacted = gateway.vault.redact(f"key={private_key_b64}")

    assert private_key_b64 not in redacted
    assert redacted == f"key={REDACTED}"
    assert private_key_b64 not in repr(gateway.vault)


def test_caller_supplied_signer_and_vault_receive_host_only_secrets(
    tmp_path: Path,
) -> None:
    seed = bytes(range(32))
    signer = ReceiptSigner(base64.b64encode(seed).decode("ascii"))
    vault = SecretVault({})
    gate = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=_ADMIN_TOKEN,
        vault=vault,
        signer=signer,
        mode_state=ModeState("clean"),
    )
    try:
        assert signer.private_key_b64() == base64.b64encode(seed).decode("ascii")
        assert vault.secret_values() >= {_ADMIN_TOKEN, signer.private_key_b64()}
        assert vault.redact(signer.private_key_b64()) == REDACTED
    finally:
        gate.close()


def test_execute_queue_and_audit_never_store_admin_token(
    gateway: TrustGate,
) -> None:
    response = gateway.execute(
        ExecuteRequest(
            server_id="unknown-server",
            tool_name="lookup",
            arguments={"note": _ADMIN_TOKEN, "nested": [_ADMIN_TOKEN]},
            session_id=_SESSION_ID,
        )
    )

    assert response.decision == "pause_for_review"
    assert response.case_id is not None
    assert _ADMIN_TOKEN not in response.model_dump_json()

    case = gateway.queue.get(response.case_id)
    assert case is not None
    assert _ADMIN_TOKEN not in case.model_dump_json()
    assert _ADMIN_TOKEN not in json.dumps(gateway.queue.get_context(case.case_id))

    decided = gateway.decide(
        case.case_id,
        QueueDecisionRequest(
            action="approve",
            note=f"reviewed {_ADMIN_TOKEN} and approved",
        ),
        reviewer="reviewer-bob",
    )

    assert _ADMIN_TOKEN not in decided.model_dump_json()
    assert decided.reviewer_note == f"reviewed {REDACTED} and approved"
    stored = gateway.queue.get(case.case_id)
    assert stored is not None
    assert stored.reviewer_note == decided.reviewer_note
    assert _ADMIN_TOKEN not in stored.model_dump_json()

    entries = gateway.audit_entries(limit=500)
    assert entries
    for entry in entries:
        assert _ADMIN_TOKEN not in entry.payload_json
        assert _ADMIN_TOKEN not in entry.model_dump_json()


def test_firewall_output_scan_flags_admin_token_and_signing_key(
    gateway: TrustGate,
) -> None:
    private_key_b64 = gateway.signer.private_key_b64()

    admin_findings = gateway.firewall.stage4_verify_output({"k": _ADMIN_TOKEN})
    key_findings = gateway.firewall.stage4_verify_output({"k": private_key_b64})

    assert "RULE_SECRET_API_KEY_LEAK" in {item.rule_id for item in admin_findings}
    assert "RULE_SECRET_API_KEY_LEAK" in {item.rule_id for item in key_findings}


def test_register_host_only_value_strips_ignores_empty_and_overwrites() -> None:
    vault = SecretVault({})

    vault.register_host_only_value("literal", "  fake-literal-secret-123  ")
    assert vault.secret_values() == {"fake-literal-secret-123"}
    assert vault.redact("value=fake-literal-secret-123") == f"value={REDACTED}"

    vault.register_host_only_value("literal", "fake-replacement-secret-456")
    assert vault.secret_values() == {"fake-replacement-secret-456"}

    vault.register_host_only_value("literal", "   ")
    assert vault.secret_values() == set()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))