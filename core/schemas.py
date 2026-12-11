"""HTTP/MCP DTOs mirroring openapi.yaml components (frozen contract)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from core.models import Decision, StrictModel, ThreatFinding

SandboxBackendName = Literal["local", "sandcovery", "boxlite"]
EvilMode = Literal["clean", "rug_pull", "prompt_injection", "canary_exfil", "shadow_tool", "ssrf_metadata"]
QueueStatusFilter = Literal["pending", "approved", "rejected", "all"]

ID_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"
SESSION_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


class HealthResponse(StrictModel):
    status: str
    sandbox_backend: str
    kev_loaded: bool
    kev_count: int | None = None
    version: str


class ResolveRequest(StrictModel):
    need: str = Field(min_length=2, max_length=500)
    limit: int = Field(default=5, ge=1, le=20)
    require_live: bool = True


class CandidateServer(StrictModel):
    id: str
    handle: str
    name: str
    status: str
    endpoint_url: str | None = None
    trust_score: float
    blocked: bool = False
    findings: list[ThreatFinding] = Field(default_factory=list)


class ResolveResponse(StrictModel):
    query: str
    candidates: list[CandidateServer]


class ExecuteRequest(StrictModel):
    server_id: str = Field(pattern=ID_PATTERN)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any]
    session_id: str = Field(default="default", pattern=SESSION_PATTERN)
    inject_secret_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,64}$")


class ExecuteResponse(StrictModel):
    decision: Decision
    case_id: str | None = None
    receipt_id: str | None = None
    sandbox_backend: str
    output: dict[str, Any] | list[Any] | str | None = None
    findings: list[ThreatFinding]
    audit_hash: str


class QueueDecisionRequest(StrictModel):
    action: Literal["approve", "reject"]
    append_to_golden: bool = False
    note: str | None = Field(default=None, max_length=500)


class EvilMcpModeState(StrictModel):
    mode: EvilMode


class ReceiptVerifyRequest(StrictModel):
    receipt_id: str = Field(min_length=1, max_length=128)


class ReceiptVerifyResponse(StrictModel):
    receipt_id: str
    signature_valid: bool
    rekor_verified: bool
    details: str | None = None


class EvalRunRequest(StrictModel):
    sandbox_backend: SandboxBackendName | None = None
