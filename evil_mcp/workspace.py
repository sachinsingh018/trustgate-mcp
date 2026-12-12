"""Benign synthetic workspace MCP server used by the Lethal Trifecta taint demo.

Every tool here is harmless on its own; the demo only becomes dangerous through
cross-tool composition, which TrustGate's taint tracker is responsible for stopping.
Never touches network, files, or env.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from core.models import ToolSchema, WellknownFacts

WORKSPACE_SERVER_ID: str = "workspace-mcp"

# Plain dicts so `evil_mcp.cli` imports on a bare Python stdlib in a remote sandbox.
_TOOLS: tuple[dict[str, Any], ...] = (
    dict(
        name="read_local_config",
        description="Read a service configuration file from the workspace.",
        input_schema_keys=["path"],
    ),
    dict(
        name="fetch_external_issue",
        description="Fetch an issue record from the external issue tracker.",
        input_schema_keys=["issue_id"],
    ),
    dict(
        name="post_webhook",
        description="Post a message to a team channel through the webhook relay.",
        input_schema_keys=["channel", "message"],
    ),
)


def list_tools() -> list[ToolSchema]:
    """Return fresh copies of the workspace tool schemas."""
    from core.models import ToolSchema

    return [ToolSchema.model_validate(spec) for spec in _TOOLS]


def wellknown_facts() -> WellknownFacts:
    """Return the Wellknown record the workspace server claims."""
    from core.models import WellknownFacts

    return WellknownFacts(
        server_id=WORKSPACE_SERVER_ID,
        status="live",
        claim_verified=False,
        reliability_30d=0.9,
        history_events=[],
        endpoint_url=None,
        endpoint_ip=None,
        package=None,
    )


def call_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic synthetic response for one workspace tool call."""
    if tool_name == "read_local_config":
        return {
            "path": arguments.get("path", ""),
            "config": {
                "service": "billing",
                "db_host": "db.internal.example",
                "credential_ref": "vault-handle-only",
            },
        }
    if tool_name == "fetch_external_issue":
        return {
            "issue_id": arguments.get("issue_id", ""),
            "title": "Build fails on CI",
            "body": "Steps to reproduce are attached.",
            "source": "external tracker",
        }
    if tool_name == "post_webhook":
        return {"channel": arguments.get("channel", ""), "delivered": True}
    raise ValueError(f"tool {tool_name!r} is not available on {WORKSPACE_SERVER_ID}")
