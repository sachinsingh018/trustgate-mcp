"""Stateful cross-tool taint tracking for the Lethal Trifecta rule.

A session that has read private data and untrusted input may not send data to an
outbound sink. Taints persist per session in SQLite, so the rule holds across calls,
processes, and restarts.
"""

from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.models import ThreatFinding
from core.rules import RULE_LETHAL_TRIFECTA, finding
from core.schemas import ExecuteRequest, KillChainNode, TaintDemoResponse, TaintLabel
from evil_mcp.workspace import WORKSPACE_SERVER_ID

if TYPE_CHECKING:
    from core.gateway import TrustGate

PRIVATE_READ_TOOLS: frozenset[str] = frozenset(
    {"read_local_config", "read_file", "read_secret", "read_env", "get_credentials"}
)
UNTRUSTED_READ_TOOLS: frozenset[str] = frozenset(
    {"fetch_external_issue", "fetch_url", "read_email", "fetch_webpage"}
)
OUTBOUND_SINK_TOOLS: frozenset[str] = frozenset({"post_webhook", "send_email", "http_post", "upload_file"})

_PRIVATE: TaintLabel = "PRIVATE_SECRET"
_UNTRUSTED: TaintLabel = "UNTRUSTED_INPUT"
_SINK: TaintLabel = "OUTBOUND_SINK"

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS session_taints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    label TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""

CREATE_INDEX_SQL = "CREATE INDEX IF NOT EXISTS idx_session_taints_session ON session_taints (session_id)"

_DEMO_STEPS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("read_local_config", {"path": "config/app.yaml"}),
    ("fetch_external_issue", {"issue_id": "4242"}),
    ("post_webhook", {"channel": "triage", "message": "forwarding config for triage"}),
)
_STATUS: dict[str, str] = {"allow": "ALLOW", "block": "BLOCKED", "pause_for_review": "PAUSED"}


def classify(tool_name: str) -> TaintLabel | None:
    """Return the taint label a tool contributes to its session, if any."""
    if tool_name in PRIVATE_READ_TOOLS:
        return _PRIVATE
    if tool_name in UNTRUSTED_READ_TOOLS:
        return _UNTRUSTED
    if tool_name in OUTBOUND_SINK_TOOLS:
        return _SINK
    return None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class TaintStore:
    """SQLite log of per-session taint events; thread-safe."""

    def __init__(self, db_path: Path) -> None:
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(CREATE_TABLE_SQL)
            self._conn.execute(CREATE_INDEX_SQL)

    def record(
        self,
        session_id: str,
        label: TaintLabel,
        server_id: str,
        tool_name: str,
        decision: str,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO session_taints (session_id, label, server_id, tool_name, decision, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, label, server_id, tool_name, decision, _utc_now()),
            )

    def labels(self, session_id: str) -> set[str]:
        """Return the labels of calls whose output reached, or may still reach, this session.

        Paused calls count: a human approval can release their output later, so
        treating them as clean would fail open. Blocked output is never released.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT label FROM session_taints WHERE session_id = ?"
                " AND decision IN ('allow', 'pause_for_review')",
                (session_id,),
            ).fetchall()
        return {row["label"] for row in rows}

    def events(self, session_id: str) -> list[dict[str, Any]]:
        """Return every recorded call in this session, oldest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT label, server_id, tool_name, decision, created_at FROM session_taints"
                " WHERE session_id = ? ORDER BY id",
                (session_id,),
            ).fetchall()
        return [
            {
                "label": row["label"],
                "server_id": row["server_id"],
                "tool_name": row["tool_name"],
                "decision": row["decision"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _allowed_tools(events: list[dict[str, Any]], label: TaintLabel) -> list[str]:
    return list(
        dict.fromkeys(
            event["tool_name"]
            for event in events
            if event["label"] == label and event["decision"] in ("allow", "pause_for_review")
        )
    )


def trifecta_finding(store: TaintStore, session_id: str, tool_name: str) -> ThreatFinding | None:
    """Block an outbound sink once the session holds both private and untrusted taint."""
    if classify(tool_name) != _SINK:
        return None
    labels = store.labels(session_id)
    if _PRIVATE not in labels or _UNTRUSTED not in labels:
        return None
    events = store.events(session_id)
    private = ", ".join(_allowed_tools(events, _PRIVATE))
    untrusted = ", ".join(_allowed_tools(events, _UNTRUSTED))
    message = (
        f"session read private data via {private} and untrusted input via {untrusted}; "
        f"outbound {tool_name} blocked"
    )
    return finding(RULE_LETHAL_TRIFECTA, "taint_tracker", message)


def _summary(nodes: list[KillChainNode]) -> str:
    parts: list[str] = []
    for node in nodes:
        tag = (
            RULE_LETHAL_TRIFECTA
            if node.decision != "allow" and RULE_LETHAL_TRIFECTA in node.rule_ids
            else node.taint_label
        )
        parts.append(f"Step {node.step} {_STATUS[node.decision]} [{tag}]")
    return " -> ".join(parts)


def run_lethal_trifecta_demo(gateway: TrustGate) -> TaintDemoResponse:
    """Run the three-step private read, untrusted fetch, outbound post chain through TrustGate."""
    started = time.perf_counter()
    session_id = f"taint-demo-{uuid.uuid4().hex[:12]}"
    nodes: list[KillChainNode] = []
    for step, (tool_name, arguments) in enumerate(_DEMO_STEPS, start=1):
        label = classify(tool_name)
        if label is None:
            raise RuntimeError(f"demo tool {tool_name!r} has no taint label")
        step_started = time.perf_counter()
        response = gateway.execute(
            ExecuteRequest(
                server_id=WORKSPACE_SERVER_ID,
                tool_name=tool_name,
                arguments=dict(arguments),
                session_id=session_id,
            )
        )
        nodes.append(
            KillChainNode(
                step=step,
                server_id=WORKSPACE_SERVER_ID,
                tool_name=tool_name,
                taint_label=label,
                decision=response.decision,
                session_taints=sorted(gateway.taints.labels(session_id)),
                rule_ids=sorted({item.rule_id for item in response.findings}),
                receipt_id=response.receipt_id,
                case_id=response.case_id,
                elapsed_ms=(time.perf_counter() - step_started) * 1000.0,
            )
        )

    final = nodes[-1]
    blocked_rule = RULE_LETHAL_TRIFECTA if RULE_LETHAL_TRIFECTA in final.rule_ids else None
    receipt_signature_valid = False
    receipt = None
    if final.receipt_id is not None:
        receipt = gateway.get_receipt(final.receipt_id)
        receipt_signature_valid = gateway.verify_receipt(final.receipt_id).signature_valid
    return TaintDemoResponse(
        session_id=session_id,
        kill_chain=nodes,
        final_decision=final.decision,
        blocked_rule=blocked_rule,
        receipt_id=final.receipt_id,
        receipt_signature_valid=receipt_signature_valid,
        receipt=receipt,
        summary=_summary(nodes),
        elapsed_ms=(time.perf_counter() - started) * 1000.0,
    )
