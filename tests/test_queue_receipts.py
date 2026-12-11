"""Security tests for the four-eyes review queue and Ed25519 receipts."""

from __future__ import annotations

import base64
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from core.audit import AuditLedger
from core.models import ThreatFinding
from core.queue import ReviewQueue
from core.receipts import (
    ReceiptRecord,
    ReceiptSigner,
    ReceiptStore,
    RekorVerifier,
    canonical_receipt_v1,
)

# Deterministic 32 fake bytes: a known key makes public key derivation testable.
_TEST_PRIVATE_KEY_B64 = base64.b64encode(bytes(range(32))).decode("ascii")


@pytest.fixture()
def signer() -> ReceiptSigner:
    return ReceiptSigner(_TEST_PRIVATE_KEY_B64)


def _finding(rule_id: str = "RULE_EXFIL_URL") -> ThreatFinding:
    return ThreatFinding(
        rule_id=rule_id,
        severity="high",
        source="test",
        message="blocked by policy",
    )


@pytest.fixture()
def queue_env(tmp_path: Path) -> Iterator[tuple[ReviewQueue, AuditLedger, Path]]:
    audit = AuditLedger(tmp_path / "audit.db")
    queue = ReviewQueue(tmp_path / "review.db", audit)
    try:
        yield queue, audit, tmp_path / "review.db"
    finally:
        queue.close()
        audit.close()


def _enqueue(queue: ReviewQueue, *, requested_by: str = "alice", tool_name: str = "tool"):
    return queue.enqueue(
        "srv-1",
        tool_name,
        "tool surface changed",
        [_finding()],
        requested_by=requested_by,
        context={"tool_name": tool_name, "call_id": "call-1"},
    )


def test_enqueue_creates_pending_case_and_audit_entry(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, audit, _ = queue_env

    case = _enqueue(queue)

    assert case.case_id.startswith("case_")
    assert case.status == "pending"
    assert case.decided_at is None
    assert case.reviewer_note is None
    assert case.findings == [_finding()]
    assert queue.get(case.case_id) == case
    assert [item.case_id for item in queue.list_cases("pending")] == [case.case_id]
    assert queue.get_context(case.case_id) == {"tool_name": "tool", "call_id": "call-1"}

    events = audit.list_entries()
    assert [entry.event_type for entry in events] == ["queue_enqueued"]
    payload = json.loads(events[0].payload_json)
    assert payload["case_id"] == case.case_id
    assert payload["requested_by"] == "alice"
    assert audit.verify().valid is True


def test_approve_transitions_case_and_records_reviewer(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, audit, _ = queue_env
    case = _enqueue(queue, requested_by="alice")

    decided = queue.decide(case.case_id, "approve", reviewer="bob", note="looks fine")

    assert decided.status == "approved"
    assert decided.decided_at is not None
    assert decided.reviewer_note == "looks fine"
    assert queue.list_cases("pending") == []
    assert [item.case_id for item in queue.list_cases("approved")] == [case.case_id]
    decision_events = [entry for entry in audit.list_entries() if entry.event_type == "queue_decision"]
    assert len(decision_events) == 1
    payload = json.loads(decision_events[0].payload_json)
    assert payload["action"] == "approve"
    assert payload["reviewer"] == "bob"
    assert audit.verify().valid is True


def test_reject_transitions_case(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, _, _ = queue_env
    case = _enqueue(queue, requested_by="alice")

    decided = queue.decide(case.case_id, "reject", reviewer="bob")

    assert decided.status == "rejected"
    assert decided.decided_at is not None
    assert queue.list_cases("pending") == []
    assert [item.case_id for item in queue.list_cases("rejected")] == [case.case_id]


def test_status_filters_include_all(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, _, _ = queue_env
    first = _enqueue(queue, tool_name="one")
    second = _enqueue(queue, tool_name="two")
    third = _enqueue(queue, tool_name="three")
    queue.decide(second.case_id, "approve", reviewer="bob")

    pending = {item.case_id for item in queue.list_cases("pending")}
    approved = {item.case_id for item in queue.list_cases("approved")}
    rejected = queue.list_cases("rejected")
    everything = queue.list_cases("all")

    assert pending == {first.case_id, third.case_id}
    assert approved == {second.case_id}
    assert rejected == []
    assert {item.case_id for item in everything} == {
        first.case_id,
        second.case_id,
        third.case_id,
    }
    assert [item.case_id for item in everything] == [
        third.case_id,
        second.case_id,
        first.case_id,
    ]


def test_four_eyes_violation_is_refused(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, audit, _ = queue_env
    case = _enqueue(queue, requested_by="alice")

    with pytest.raises(ValueError):
        queue.decide(case.case_id, "approve", reviewer="alice")

    stored = queue.get(case.case_id)
    assert stored is not None
    assert stored.status == "pending"
    assert stored.decided_at is None
    assert [entry.event_type for entry in audit.list_entries()] == ["queue_enqueued"]


def test_double_decide_is_refused(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, _, _ = queue_env
    case = _enqueue(queue, requested_by="alice")
    queue.decide(case.case_id, "approve", reviewer="bob")

    with pytest.raises(ValueError):
        queue.decide(case.case_id, "reject", reviewer="carol")

    stored = queue.get(case.case_id)
    assert stored is not None
    assert stored.status == "approved"


def test_unknown_case_raises_keyerror(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, _, _ = queue_env

    with pytest.raises(KeyError):
        queue.decide("case_missing", "approve", reviewer="bob")
    assert queue.get("case_missing") is None
    assert queue.get_context("case_missing") == {}


def test_pending_cases_never_auto_clear(
    queue_env: tuple[ReviewQueue, AuditLedger, Path],
) -> None:
    queue, audit, db_path = queue_env
    case = _enqueue(queue, requested_by="alice")

    # Age the case far beyond any plausible TTL, then simulate a restart.
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute(
            "UPDATE review_queue SET created_at = ? WHERE case_id = ?",
            ("2020-01-01T00:00:00Z", case.case_id),
        )
        connection.commit()
    finally:
        connection.close()
    queue.close()

    reopened = ReviewQueue(db_path, audit)
    try:
        pending = reopened.list_cases("pending")
        assert [item.case_id for item in pending] == [case.case_id]
        assert pending[0].status == "pending"
        assert pending[0].decided_at is None
        decided = reopened.decide(case.case_id, "approve", reviewer="bob")
        assert decided.status == "approved"
    finally:
        reopened.close()


def _signed_record(signer: ReceiptSigner) -> ReceiptRecord:
    return signer.sign({"tool": "read_file", "args": {"path": "/etc/hosts"}}, {"content": "ok"}, "allow")


def test_sign_verify_roundtrip(signer: ReceiptSigner) -> None:
    record = _signed_record(signer)

    assert record.receipt_id.startswith("rcpt_")
    assert record.input_hash.startswith("sha256:")
    assert record.output_hash.startswith("sha256:")
    assert record.input_hash != record.output_hash
    assert record.signature_b64
    assert record.public_key_b64 == signer.public_key_b64
    assert signer.verify(record) is True
    assert ReceiptSigner.verify(record) is True


def test_tampering_any_signed_field_fails_verification(signer: ReceiptSigner) -> None:
    record = _signed_record(signer)
    other_signer = ReceiptSigner()
    tampered = {
        "outcome": record.model_copy(update={"outcome": "block"}),
        "input_hash": record.model_copy(update={"input_hash": "sha256:" + "a" * 64}),
        "output_hash": record.model_copy(update={"output_hash": "sha256:" + "b" * 64}),
        "created_at": record.model_copy(update={"created_at": "2020-01-01T00:00:00Z"}),
        "signature": record.model_copy(
            update={"signature_b64": base64.b64encode(b"\x00" * 64).decode("ascii")}
        ),
        "public_key": record.model_copy(update={"public_key_b64": other_signer.public_key_b64}),
    }

    for field_name, mutated in tampered.items():
        assert ReceiptSigner.verify(mutated) is False, field_name


def test_supplied_private_key_derives_stable_public_key() -> None:
    first = ReceiptSigner(_TEST_PRIVATE_KEY_B64)
    second = ReceiptSigner(_TEST_PRIVATE_KEY_B64)

    assert first.public_key_b64 == second.public_key_b64
    assert len(base64.b64decode(first.public_key_b64)) == 32
    assert ReceiptSigner.verify(_signed_record(first)) is True
    assert ReceiptSigner.verify(_signed_record(second)) is True


@pytest.mark.parametrize(
    "private_key_b64",
    [
        pytest.param("not base64!!", id="junk"),
        pytest.param(base64.b64encode(b"\x01" * 31).decode("ascii"), id="31-bytes"),
        pytest.param("", id="empty"),
    ],
)
def test_bad_private_key_raises_value_error(private_key_b64: str) -> None:
    with pytest.raises(ValueError):
        ReceiptSigner(private_key_b64)


def test_canonical_receipt_bytes_are_deterministic_and_sorted(signer: ReceiptSigner) -> None:
    record = _signed_record(signer)

    first = canonical_receipt_v1(record)
    second = canonical_receipt_v1(record)

    assert first == second
    body = json.loads(first.decode("utf-8"))
    assert list(body) == sorted(body)
    assert body == {
        "v": 1,
        "receiptId": record.receipt_id,
        "inputHash": record.input_hash,
        "outputHash": record.output_hash,
        "outcome": record.outcome,
        "createdAt": record.created_at,
        "publicKey": record.public_key_b64,
    }
    independent = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert first == independent


def test_receipt_store_save_get_and_missing(tmp_path: Path) -> None:
    db_path = tmp_path / "receipts.db"
    record = _signed_record(ReceiptSigner(_TEST_PRIVATE_KEY_B64))

    store = ReceiptStore(db_path)
    try:
        store.save(record)
        assert store.get(record.receipt_id) == record
        assert store.get("rcpt_missing") is None
    finally:
        store.close()

    reopened = ReceiptStore(db_path)
    try:
        assert reopened.get(record.receipt_id) == record
    finally:
        reopened.close()


def test_rekor_verifier_offline_fails_closed(signer: ReceiptSigner) -> None:
    record = _signed_record(signer)

    result = RekorVerifier(offline=True).verify(record)

    assert isinstance(result, tuple)
    ok, reason = result
    assert ok is False
    assert isinstance(reason, str)
    assert reason


def test_rekor_anchor_lookup_error_fails_closed(signer: ReceiptSigner) -> None:
    record = _signed_record(signer).model_copy(
        update={"wellknown_receipt_id": "wk_receipt_0001"}
    )

    def exploding_lookup(anchor_id: str) -> bool:
        raise RuntimeError("anchor registry down")

    ok, reason = RekorVerifier(anchor_lookup=exploding_lookup).verify(record)

    assert ok is False
    assert reason
