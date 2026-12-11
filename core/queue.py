"""Four-eyes human review queue. Cases never auto-clear."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from core.audit import AuditLedger, canonical_json
from core.models import StrictModel, ThreatFinding

CaseStatus = Literal["pending", "approved", "rejected"]

MAX_NOTE_LENGTH = 500

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS review_queue (
    case_id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    reviewer_note TEXT,
    requested_by TEXT NOT NULL,
    reviewer TEXT,
    context_json TEXT NOT NULL
)
"""


class QueueCase(StrictModel):
    case_id: str
    server_id: str
    tool_name: str
    status: CaseStatus
    reason: str
    findings: list[ThreatFinding]
    created_at: str
    decided_at: str | None = None
    reviewer_note: str | None = None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ReviewQueue:
    """SQLite-backed approval queue wired to the audit ledger.

    Pending cases stay pending forever until a human decides them: there is no
    TTL, timeout, or automatic approval path.
    """

    def __init__(self, db_path: str | Path, audit: AuditLedger) -> None:
        raw = str(db_path)
        if raw != ":memory:":
            path = Path(db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = str(path)
        self._lock = threading.RLock()
        self._audit = audit
        self._conn = sqlite3.connect(raw, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(CREATE_TABLE_SQL)

    def enqueue(
        self,
        server_id: str,
        tool_name: str,
        reason: str,
        findings: list[ThreatFinding],
        *,
        requested_by: str,
        context: dict[str, Any] | None = None,
    ) -> QueueCase:
        """Create a pending case and audit the enqueue."""
        if not requested_by or not requested_by.strip():
            raise ValueError("requested_by is required")
        case_id = "case_" + uuid.uuid4().hex[:16]
        created_at = _utc_now()
        normalized = [ThreatFinding.model_validate(finding) for finding in findings]
        findings_json = canonical_json([finding.model_dump() for finding in normalized])
        context_json = canonical_json(dict(context or {}))
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO review_queue (case_id, server_id, tool_name, status, reason,"
                    " findings_json, created_at, decided_at, reviewer_note, requested_by,"
                    " reviewer, context_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        case_id,
                        server_id,
                        tool_name,
                        "pending",
                        reason,
                        findings_json,
                        created_at,
                        None,
                        None,
                        requested_by,
                        None,
                        context_json,
                    ),
                )
            self._audit.append(
                "queue_enqueued",
                {
                    "case_id": case_id,
                    "server_id": server_id,
                    "tool_name": tool_name,
                    "reason": reason,
                    "requested_by": requested_by,
                },
            )
        return QueueCase(
            case_id=case_id,
            server_id=server_id,
            tool_name=tool_name,
            status="pending",
            reason=reason,
            findings=normalized,
            created_at=created_at,
            decided_at=None,
            reviewer_note=None,
        )

    def list_cases(self, status: str = "pending") -> list[QueueCase]:
        """Return cases newest first; `status="all"` returns every case."""
        if status not in ("pending", "approved", "rejected", "all"):
            raise ValueError(f"unknown status: {status}")
        with self._lock:
            if status == "all":
                rows = self._conn.execute(
                    "SELECT * FROM review_queue ORDER BY rowid DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM review_queue WHERE status = ? ORDER BY rowid DESC",
                    (status,),
                ).fetchall()
        return [self._row_to_case(row) for row in rows]

    def get(self, case_id: str) -> QueueCase | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM review_queue WHERE case_id = ?", (case_id,)
            ).fetchone()
        return None if row is None else self._row_to_case(row)

    def get_context(self, case_id: str) -> dict[str, Any]:
        """Stored caller context for a case, or an empty dict when absent."""
        with self._lock:
            row = self._conn.execute(
                "SELECT context_json FROM review_queue WHERE case_id = ?", (case_id,)
            ).fetchone()
        if row is None:
            return {}
        parsed = json.loads(str(row["context_json"]))
        return parsed if isinstance(parsed, dict) else {}

    def decide(
        self,
        case_id: str,
        action: str,
        *,
        reviewer: str,
        note: str | None = None,
    ) -> QueueCase:
        """Record a human decision. Four-eyes is enforced here."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM review_queue WHERE case_id = ?", (case_id,)
            ).fetchone()
            if row is None:
                raise KeyError(case_id)
            if str(row["status"]) != "pending":
                raise ValueError("already decided")
            if action not in ("approve", "reject"):
                raise ValueError(f"unknown action: {action}")
            reviewer_clean = (reviewer or "").strip()
            requested_by = str(row["requested_by"] or "").strip()
            if not reviewer_clean or reviewer_clean == requested_by:
                raise ValueError("four-eyes violation")
            if note is not None and len(note) > MAX_NOTE_LENGTH:
                raise ValueError("note exceeds 500 characters")

            decided_at = _utc_now()
            new_status: CaseStatus = "approved" if action == "approve" else "rejected"
            with self._conn:
                self._conn.execute(
                    "UPDATE review_queue SET status = ?, decided_at = ?, reviewer_note = ?,"
                    " reviewer = ? WHERE case_id = ?",
                    (new_status, decided_at, note, reviewer_clean, case_id),
                )
            self._audit.append(
                "queue_decision",
                {
                    "case_id": case_id,
                    "action": action,
                    "reviewer": reviewer_clean,
                    "note": note,
                },
            )
            updated = self._conn.execute(
                "SELECT * FROM review_queue WHERE case_id = ?", (case_id,)
            ).fetchone()
            if updated is None:  # pragma: no cover - row deleted under the lock
                raise KeyError(case_id)
        return self._row_to_case(updated)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> QueueCase:
        findings = [
            ThreatFinding.model_validate(item)
            for item in json.loads(str(row["findings_json"]))
        ]
        return QueueCase(
            case_id=str(row["case_id"]),
            server_id=str(row["server_id"]),
            tool_name=str(row["tool_name"]),
            status=str(row["status"]),
            reason=str(row["reason"]),
            findings=findings,
            created_at=str(row["created_at"]),
            decided_at=str(row["decided_at"]) if row["decided_at"] is not None else None,
            reviewer_note=str(row["reviewer_note"]) if row["reviewer_note"] is not None else None,
        )
