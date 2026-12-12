"""Build the public MCP Server Card served at /.well-known/mcp.json."""

from __future__ import annotations

from core.schemas import (
    McpServerCard,
    ServerCardAuth,
    ServerCardReceipts,
    ServerCardTool,
)

SERVER_CARD_SCHEMA_VERSION = "draft-2026-03-01"
SERVER_CARD_NAME = "trustgate-mcp"
SERVER_CARD_DESCRIPTION = (
    "TrustGate MCP: a firewall and verifier gateway for third-party MCP servers. "
    "It resolves, inspects, and sandboxes tool calls and signs every verdict."
)
SERVER_CARD_TOOLS: tuple[tuple[str, str], ...] = (
    ("resolve_safe_tool", "Resolve a capability need to a vetted MCP server and tool."),
    ("execute_sandboxed_tool", "Run a tool call inside the sandbox behind the firewall and return a signed receipt."),
    ("verify_receipt", "Verify an execution receipt signature and its transparency anchor."),
    ("inspect_audit_chain", "Inspect the hash-chained audit log and report chain integrity."),
)
ADMIN_ONLY_OPERATIONS: tuple[str, ...] = (
    "POST /api/v1/queue/{case_id}/decision",
    "POST /api/v1/evil-mcp/mode",
    "POST /api/v1/evals/run",
    "POST /api/v1/kill-switch",
)
SECRET_POSTURE = (
    "Credentials never enter sandboxed tools or tool arguments. The host proxy injects auth headers "
    "per bound origin; tools see opaque vault handles only."
)
TRANSPARENCY_LOG = (
    "Receipts are not yet anchored to a Sigstore Rekor transparency log: the live anchor lookup is not "
    "wired, so the verify endpoint reports rekor_verified as false."
)
CANONICAL_FORMAT = (
    "canonical JSON (sorted keys, tight separators) over the object "
    "{v, receiptId, inputHash, outputHash, outcome, createdAt, publicKey} with v set to 1"
)


def build_server_card(*, base_url: str, public_key_b64: str, version: str) -> McpServerCard:
    """Return the card for ``base_url``; never includes signing keys, admin tokens, or vault values."""

    api_base = f"{base_url.rstrip('/')}/api/v1"
    return McpServerCard(
        schema_version=SERVER_CARD_SCHEMA_VERSION,
        name=SERVER_CARD_NAME,
        version=version,
        description=SERVER_CARD_DESCRIPTION,
        endpoint=api_base,
        transports=["stdio", "http"],
        tools=[ServerCardTool(name=name, description=description) for name, description in SERVER_CARD_TOOLS],
        auth=ServerCardAuth(
            scheme="bearer",
            admin_only_operations=list(ADMIN_ONLY_OPERATIONS),
            secret_posture=SECRET_POSTURE,
        ),
        receipts=ServerCardReceipts(
            algorithm="Ed25519",
            public_key_b64=public_key_b64,
            canonical_format=CANONICAL_FORMAT,
            verify_endpoint=f"{api_base}/receipts/verify",
            transparency_log=TRANSPARENCY_LOG,
        ),
    )
