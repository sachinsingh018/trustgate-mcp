"""Append-only SHA-256 hash-chained audit ledger backed by SQLite."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.models import StrictModel

GENESIS_HASH = "0" * 64

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
)
"""

# Append-only enforcement lives in the database itself. Tamper tests must drop
# these triggers first (DROP TRIGGER audit_log_no_update; DROP TRIGGER
# audit_log_no_delete) before mutating or deleting rows.
CREATE_TRIGGER_SQL = (
    """
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is forbidden');
END
""",
    """
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is forbidden');
END
""",
)


class AuditEntry(StrictModel):
    seq: int
    timestamp: str
    event_type: str
    payload_json: str
    prev_hash: str
    entry_hash: str


class AuditVerifyResult(StrictModel):
    valid: bool
    total_entries: int
    broken_seq: int | None = None


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding: sorted keys, tight separators, no NaN."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def compute_entry_hash(
    seq: int,
    timestamp: str,
    event_type: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    """SHA-256 hex digest of the canonical entry body (entry_hash excluded)."""
    body = canonical_json(
        {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "payload_json": payload_json,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AuditLedger:
    """Thread-safe, append-only, hash-chained audit log.

    Every `append` links the new entry to its predecessor through `prev_hash`,
    so any edit, insertion, or deletion breaks `verify()` from that point on.
    The `audit_log` table additionally carries BEFORE UPDATE / BEFORE DELETE
    triggers that RAISE(ABORT); tamper tests must drop those triggers before
    mutating rows.
    """

    def __init__(self, db_path: str | Path) -> None:
        raw = str(db_path)
        if raw != ":memory:":
            path = Path(db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(raw, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(CREATE_TABLE_SQL)
            for statement in CREATE_TRIGGER_SQL:
                self._conn.execute(statement)

    def append(self, event_type: str, payload: dict[str, Any]) -> AuditEntry:
        """Append one event and return the stored entry."""
        if not isinstance(event_type, str) or not event_type:
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a dict")
        try:
            payload_json = canonical_json(payload)
        except (TypeError, ValueError) as exc:
            raise ValueError("payload must be JSON-serializable") from exc

        with self._lock:
            row = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = 1 if row is None else int(row["seq"]) + 1
            prev_hash = GENESIS_HASH if row is None else str(row["entry_hash"])
            timestamp = _utc_now()
            entry_hash = compute_entry_hash(seq, timestamp, event_type, payload_json, prev_hash)
            with self._conn:
                self._conn.execute(
                    "INSERT INTO audit_log (seq, timestamp, event_type, payload_json, prev_hash, entry_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (seq, timestamp, event_type, payload_json, prev_hash, entry_hash),
                )
        return AuditEntry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            payload_json=payload_json,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, limit: int = 100) -> list[AuditEntry]:
        """Return up to `limit` entries, newest first."""
        if limit <= 0:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, timestamp, event_type, payload_json, prev_hash, entry_hash"
                " FROM audit_log ORDER BY seq DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [self._row_to_entry(row) for row in rows]

    def verify(self) -> AuditVerifyResult:
        """Recompute the whole chain; empty ledgers are valid."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, timestamp, event_type, payload_json, prev_hash, entry_hash"
                " FROM audit_log ORDER BY seq ASC"
            ).fetchall()
        expected_seq = 1
        prev_hash = GENESIS_HASH
        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return AuditVerifyResult(valid=False, total_entries=len(rows), broken_seq=seq)
            expected_hash = compute_entry_hash(
                seq,
                str(row["timestamp"]),
                str(row["event_type"]),
                str(row["payload_json"]),
                str(row["prev_hash"]),
            )
            if str(row["prev_hash"]) != prev_hash or str(row["entry_hash"]) != expected_hash:
                return AuditVerifyResult(valid=False, total_entries=len(rows), broken_seq=seq)
            prev_hash = str(row["entry_hash"])
            expected_seq += 1
        return AuditVerifyResult(valid=True, total_entries=len(rows), broken_seq=None)

    def last_hash(self) -> str:
        """Hash of the newest entry, or the genesis hash when the ledger is empty."""
        with self._lock:
            row = self._conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return GENESIS_HASH if row is None else str(row["entry_hash"])

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()
        return 0 if row is None else int(row["n"])

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            seq=int(row["seq"]),
            timestamp=str(row["timestamp"]),
            event_type=str(row["event_type"]),
            payload_json=str(row["payload_json"]),
            prev_hash=str(row["prev_hash"]),
            entry_hash=str(row["entry_hash"]),
        )
