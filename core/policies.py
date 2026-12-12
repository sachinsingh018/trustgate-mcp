"""Persistent learned block policies: human-taught blocks and admin kill switches."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Iterable
from pathlib import Path

from core.audit import canonical_json
from core.schemas import LearnedPolicy

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS learned_policies (
    policy_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT,
    rule_ids_json TEXT NOT NULL,
    source_case_id TEXT,
    reviewer TEXT NOT NULL,
    reason TEXT NOT NULL,
    receipt_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL
)
"""

CREATE_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_learned_policies_server ON learned_policies (server_id)"

_COLUMNS = (
    "policy_id, kind, server_id, tool_name, rule_ids_json, source_case_id,"
    " reviewer, reason, receipt_id, created_at, active"
)


def new_policy_id() -> str:
    return "pol_" + uuid.uuid4().hex


def _row_to_policy(row: sqlite3.Row) -> LearnedPolicy:
    """Rebuild a policy from its row; raises ValueError when the row is corrupt."""
    active = row["active"]
    if active not in (0, 1):
        raise ValueError(f"learned policy {row['policy_id']} has invalid active flag")
    try:
        rule_ids = json.loads(row["rule_ids_json"])
        if not isinstance(rule_ids, list):
            raise ValueError("rule_ids_json must be a JSON list")
        return LearnedPolicy.model_validate(
            {
                "policy_id": row["policy_id"],
                "kind": row["kind"],
                "server_id": row["server_id"],
                "tool_name": row["tool_name"],
                "rule_ids": rule_ids,
                "source_case_id": row["source_case_id"],
                "reviewer": row["reviewer"],
                "reason": row["reason"],
                "receipt_id": row["receipt_id"],
                "created_at": row["created_at"],
                "active": bool(active),
            }
        )
    except Exception as exc:
        raise ValueError(f"learned policy row {row['policy_id']} is corrupt") from exc


class PolicyStore:
    """SQLite store for learned policies; thread-safe, newest first."""

    def __init__(self, db_path: Path) -> None:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(CREATE_TABLE_SQL)
            self._conn.execute(CREATE_INDEX_SQL)

    def add(self, policy: LearnedPolicy) -> LearnedPolicy:
        validated = LearnedPolicy.model_validate(policy)
        rule_ids_json = canonical_json(list(validated.rule_ids))
        with self._lock, self._conn:
            try:
                self._conn.execute(
                    f"INSERT INTO learned_policies ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        validated.policy_id,
                        validated.kind,
                        validated.server_id,
                        validated.tool_name,
                        rule_ids_json,
                        validated.source_case_id,
                        validated.reviewer,
                        validated.reason,
                        validated.receipt_id,
                        validated.created_at,
                        1 if validated.active else 0,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"learned policy {validated.policy_id} already exists") from exc
        return validated

    def list_policies(self, *, active_only: bool = False) -> list[LearnedPolicy]:
        """Newest first. Corrupt rows are skipped; gate lookups fail closed instead."""
        query = f"SELECT {_COLUMNS} FROM learned_policies"
        if active_only:
            query += " WHERE active = 1"
        query += " ORDER BY created_at DESC, rowid DESC"
        with self._lock:
            rows = self._conn.execute(query).fetchall()
        policies: list[LearnedPolicy] = []
        for row in rows:
            try:
                policies.append(_row_to_policy(row))
            except ValueError:
                continue
        return policies

    def _server_policies(self, server_id: str) -> list[LearnedPolicy]:
        """Every policy for one server, newest first; any corrupt row raises ValueError."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_COLUMNS} FROM learned_policies WHERE server_id = ?"
                " ORDER BY created_at DESC, rowid DESC",
                (server_id,),
            ).fetchall()
        return [_row_to_policy(row) for row in rows]

    def quarantine_for(self, server_id: str) -> LearnedPolicy | None:
        for policy in self._server_policies(server_id):
            if policy.kind == "kill_switch" and policy.active:
                return policy
        return None

    def matching_block(self, server_id: str, tool_name: str, rule_ids: Iterable[str]) -> LearnedPolicy | None:
        observed = set(rule_ids)
        for policy in self._server_policies(server_id):
            if policy.kind != "human_block" or not policy.active:
                continue
            if policy.tool_name is not None and policy.tool_name != tool_name:
                continue
            if policy.rule_ids and not observed.intersection(policy.rule_ids):
                continue
            return policy
        return None

    def close(self) -> None:
        with self._lock:
            self._conn.close()
