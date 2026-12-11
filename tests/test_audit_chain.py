"""Security tests for the append-only, hash-chained audit ledger."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from core.audit import GENESIS_HASH, AuditEntry, AuditLedger, canonical_json

DROP_TRIGGER_STATEMENTS = (
    "DROP TRIGGER IF EXISTS audit_log_no_update",
    "DROP TRIGGER IF EXISTS audit_log_no_delete",
)


@pytest.fixture()
def ledger_factory(tmp_path: Path) -> Iterator[Callable[[str], tuple[AuditLedger, Path]]]:
    """Create audit ledgers on temp files and close every connection afterwards."""
    created: list[AuditLedger] = []

    def make(name: str = "audit.db") -> tuple[AuditLedger, Path]:
        path = tmp_path / name
        ledger = AuditLedger(path)
        created.append(ledger)
        return ledger, path

    yield make
    for ledger in created:
        ledger.close()


def _append_chain(ledger: AuditLedger, count: int = 3) -> list[AuditEntry]:
    return [ledger.append("event", {"index": index}) for index in range(1, count + 1)]


def _raw_execute(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> None:
    connection = sqlite3.connect(str(db_path))
    try:
        connection.execute(sql, params)
        connection.commit()
    finally:
        connection.close()


def _tamper(db_path: Path, statements: list[tuple[str, tuple[Any, ...]]]) -> None:
    """Drop the append-only triggers the way an attacker with file access would."""
    connection = sqlite3.connect(str(db_path))
    try:
        for statement in DROP_TRIGGER_STATEMENTS:
            connection.execute(statement)
        for sql, params in statements:
            connection.execute(sql, params)
        connection.commit()
    finally:
        connection.close()


def test_append_builds_hash_chain_and_verifies(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, _ = ledger_factory()
    assert ledger.last_hash() == GENESIS_HASH

    entries = _append_chain(ledger)

    assert [entry.seq for entry in entries] == [1, 2, 3]
    assert entries[0].prev_hash == GENESIS_HASH
    for previous, current in zip(entries, entries[1:]):
        assert current.prev_hash == previous.entry_hash
    for entry in entries:
        assert len(entry.entry_hash) == 64
        assert all(char in "0123456789abcdef" for char in entry.entry_hash)
        assert entry.timestamp.endswith("Z")

    result = ledger.verify()
    assert result.valid is True
    assert result.total_entries == 3
    assert result.broken_seq is None
    assert ledger.last_hash() == entries[-1].entry_hash
    assert ledger.count() == 3


def test_empty_ledger_is_valid_and_starts_at_genesis(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, _ = ledger_factory()

    result = ledger.verify()

    assert result.valid is True
    assert result.total_entries == 0
    assert result.broken_seq is None
    assert ledger.last_hash() == GENESIS_HASH
    assert ledger.count() == 0
    assert ledger.list_entries() == []


def test_list_entries_is_newest_first_and_respects_limit(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, _ = ledger_factory()
    _append_chain(ledger, count=4)

    assert [entry.seq for entry in ledger.list_entries()] == [4, 3, 2, 1]
    assert [entry.seq for entry in ledger.list_entries(limit=2)] == [4, 3]
    assert ledger.list_entries(limit=0) == []


def test_update_and_delete_are_blocked_by_database_triggers(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    _append_chain(ledger)

    with pytest.raises(sqlite3.IntegrityError):
        _raw_execute(
            path,
            "UPDATE audit_log SET payload_json = ? WHERE seq = 1",
            (canonical_json({"forged": True}),),
        )
    with pytest.raises(sqlite3.IntegrityError):
        _raw_execute(path, "DELETE FROM audit_log WHERE seq = 1")

    assert ledger.count() == 3
    assert ledger.verify().valid is True


def test_tampered_payload_is_detected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    entries = _append_chain(ledger)
    forged_payload = canonical_json({"forged": True})

    _tamper(path, [("UPDATE audit_log SET payload_json = ? WHERE seq = 2", (forged_payload,))])

    result = ledger.verify()
    assert result.valid is False
    assert result.total_entries == 3
    assert result.broken_seq == 2
    stored = {entry.seq: entry for entry in ledger.list_entries()}
    assert stored[2].payload_json == forged_payload
    assert stored[3].entry_hash == entries[2].entry_hash


def test_tampered_entry_hash_is_detected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    _append_chain(ledger)

    _tamper(path, [("UPDATE audit_log SET entry_hash = ? WHERE seq = 2", ("f" * 64,))])

    result = ledger.verify()
    assert result.valid is False
    assert result.total_entries == 3
    assert result.broken_seq == 2


def test_deleted_middle_row_is_detected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    _append_chain(ledger)

    _tamper(path, [("DELETE FROM audit_log WHERE seq = 2", ())])

    result = ledger.verify()
    assert result.valid is False
    assert result.total_entries == 2
    assert result.broken_seq == 3


def test_forged_row_appended_to_tail_is_detected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    _append_chain(ledger)
    forged_seq = 9
    forged_timestamp = "2020-01-01T00:00:00Z"
    forged_payload = canonical_json({"forged": True})

    _tamper(
        path,
        [
            (
                "INSERT INTO audit_log (seq, timestamp, event_type, payload_json,"
                " prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    forged_seq,
                    forged_timestamp,
                    "forged",
                    forged_payload,
                    GENESIS_HASH,
                    "0" * 64,
                ),
            )
        ],
    )

    result = ledger.verify()
    assert result.valid is False
    assert result.total_entries == 4
    assert result.broken_seq == forged_seq


def test_reordered_payloads_are_detected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
) -> None:
    ledger, path = ledger_factory()
    entries = _append_chain(ledger)
    first_payload = entries[0].payload_json
    second_payload = entries[1].payload_json

    _tamper(
        path,
        [
            ("UPDATE audit_log SET payload_json = ? WHERE seq = 1", (second_payload,)),
            ("UPDATE audit_log SET payload_json = ? WHERE seq = 2", (first_payload,)),
        ],
    )

    result = ledger.verify()
    assert result.valid is False
    assert result.total_entries == 3
    assert result.broken_seq == 1


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"bad": object()}, id="arbitrary-object"),
        pytest.param({"bad": float("nan")}, id="nan"),
        pytest.param({"bad": b"bytes"}, id="bytes"),
    ],
)
def test_non_json_payload_is_rejected(
    ledger_factory: Callable[[str], tuple[AuditLedger, Path]],
    payload: dict[str, Any],
) -> None:
    ledger, _ = ledger_factory()

    with pytest.raises(ValueError):
        ledger.append("event", payload)

    assert ledger.count() == 0
    assert ledger.verify().valid is True
