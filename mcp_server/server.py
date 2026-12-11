"""MCP server exposing the TrustGate firewall tools over stdio."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from core.config import VERSION
from core.gateway import TrustGate
from core.schemas import (
    ExecuteRequest,
    ReceiptVerifyRequest,
    ResolveRequest,
)

RESOLVE_DESCRIPTION = (
    "Resolve candidate MCP servers for a need, ranked by firewall findings, threat intel, "
    "and Wellknown reliability. Read-only: nothing is executed."
)
EXECUTE_DESCRIPTION = (
    "Execute one tool call through the TrustGate firewall, sandbox containment, and output "
    "verifiers. Returns the policy decision, findings, receipt id, and audit hash."
)
VERIFY_RECEIPT_DESCRIPTION = (
    "Verify a TrustGate execution receipt signature and its Rekor anchor. Returns validity "
    "details only; never re-executes anything."
)
AUDIT_DESCRIPTION = (
    "Inspect recent hash-chained audit ledger entries and optionally verify every link in "
    "the chain. Read-only."
)


def _error(exc: Exception) -> dict[str, Any]:
    return {"error": str(exc)}


def _internal_error() -> dict[str, Any]:
    return {"error": "internal error"}


def build_mcp_server(gateway: TrustGate) -> MCPServer:
    """Build and register the four TrustGate MCP tools on one MCPServer."""

    server = MCPServer(name="trustgate", version=VERSION)

    def resolve_safe_tool(
        need: str, constraints: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Resolve candidate MCP servers for a need."""

        payload: dict[str, Any] = {"need": need}
        if constraints is not None:
            if not isinstance(constraints, dict):
                return {"error": "constraints must be an object"}
            payload.update(constraints)
        try:
            request = ResolveRequest.model_validate(payload)
        except ValidationError as exc:
            return _error(exc)
        try:
            response = gateway.resolve(request)
        except Exception:
            return _internal_error()
        return response.model_dump(mode="json")

    def execute_sandboxed_tool(
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        session_id: str = "default",
    ) -> dict[str, Any]:
        """Execute one tool call through the firewall and sandbox."""

        try:
            request = ExecuteRequest.model_validate(
                {
                    "server_id": server_id,
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "session_id": session_id,
                }
            )
        except ValidationError as exc:
            return _error(exc)
        try:
            response = gateway.execute(request)
        except Exception:
            return _internal_error()
        return response.model_dump(mode="json")

    def verify_receipt(receipt_id: str) -> dict[str, Any]:
        """Verify a signed execution receipt."""

        try:
            request = ReceiptVerifyRequest.model_validate({"receipt_id": receipt_id})
        except ValidationError as exc:
            return _error(exc)
        try:
            response = gateway.verify_receipt(request.receipt_id)
        except Exception:
            return _internal_error()
        return response.model_dump(mode="json")

    def inspect_audit_chain(limit: int = 20, verify_links: bool = True) -> dict[str, Any]:
        """Inspect recent audit entries and verify the hash chain."""

        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            return {"error": "limit must be an integer between 1 and 500"}
        if not isinstance(verify_links, bool):
            return {"error": "verify_links must be a boolean"}
        try:
            entries = gateway.audit_entries(limit)
        except Exception:
            return _internal_error()
        verification: dict[str, Any] | None = None
        if verify_links:
            try:
                verification = gateway.verify_audit().model_dump(mode="json")
            except Exception:
                verification = None
        return {
            "entries": [entry.model_dump(mode="json") for entry in entries],
            "verification": verification,
        }

    server.add_tool(
        resolve_safe_tool,
        name="resolve_safe_tool",
        description=RESOLVE_DESCRIPTION,
    )
    server.add_tool(
        execute_sandboxed_tool,
        name="execute_sandboxed_tool",
        description=EXECUTE_DESCRIPTION,
    )
    server.add_tool(
        verify_receipt,
        name="verify_receipt",
        description=VERIFY_RECEIPT_DESCRIPTION,
    )
    server.add_tool(
        inspect_audit_chain,
        name="inspect_audit_chain",
        description=AUDIT_DESCRIPTION,
    )
    return server
