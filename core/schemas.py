"""HTTP/MCP DTOs mirroring openapi.yaml components (frozen contract)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from core.models import Decision, StrictModel, ThreatFinding
from core.receipts import ReceiptRecord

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
    risk_budget: float = Field(default=0.25, ge=0.0, le=1.0)
    require_claim_verified: bool = False


class CandidateServer(StrictModel):
    id: str
    handle: str
    name: str
    status: str
    endpoint_url: str | None = None
    trust_score: float
    blocked: bool = False
    findings: list[ThreatFinding] = Field(default_factory=list)
    routing_probability: float | None = None
    active_mu: float | None = None
    predicted_cost: float | None = None
    risk_budget: float | None = None


class ResolveResponse(StrictModel):
    query: str
    candidates: list[CandidateServer]
    cached_snapshot: bool = False


class ExecuteRequest(StrictModel):
    server_id: str = Field(pattern=ID_PATTERN)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any]
    session_id: str = Field(default="default", pattern=SESSION_PATTERN)
    inject_secret_name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,64}$")


class StageTimingsMs(StrictModel):
    """Per-stage wall-clock timings for one execution, in milliseconds."""

    wellknown_ms: float = Field(ge=0.0)
    owasp_rules_ms: float = Field(ge=0.0)
    squarecb_ms: float = Field(ge=0.0)
    sandbox_ms: float = Field(ge=0.0)
    receipt_sign_ms: float = Field(ge=0.0)
    total_ms: float = Field(ge=0.0)
    llm_checker_ms: float | None = Field(default=None, ge=0.0)


OriginCheckStatus = Literal["allowed", "refused", "not_requested"]


class VaultTrace(StrictModel):
    """What the tool could see of host-proxy credentials; never a raw secret or canary."""

    tool_visible_handle: str
    origin_check_status: OriginCheckStatus
    target_origin: str | None = None
    canary_bytes_leaked: int = Field(default=0, ge=0)


class ExecuteResponse(StrictModel):
    decision: Decision
    case_id: str | None = None
    receipt_id: str | None = None
    sandbox_backend: str
    output: dict[str, Any] | list[Any] | str | None = None
    findings: list[ThreatFinding]
    audit_hash: str
    agent_guidance: str | None = None
    stage_timings_ms: StageTimingsMs | None = None
    vault_trace: VaultTrace | None = None


AgentScenario = Literal["clean_sec_lookup", "evil_rug_pull"]
AgentMode = Literal["live", "offline_replay"]
AgentToolName = Literal["resolve_safe_tool", "execute_sandboxed_tool", "verify_receipt"]
AgentStopReason = Literal["completed", "step_cap", "time_cap", "llm_error"]


class AgentRunRequest(StrictModel):
    scenario: AgentScenario
    prompt: str | None = Field(default=None, min_length=2, max_length=1000)
    require_live: bool = False
    session_id: str = Field(default="agent", pattern=SESSION_PATTERN)


class AgentToolCall(StrictModel):
    step: int = Field(ge=1, le=4)
    tool: AgentToolName
    arguments: dict[str, Any]
    decision: Decision | None = None
    agent_guidance: str | None = None
    receipt_id: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    summary: str = Field(max_length=500)
    duration_ms: float = Field(ge=0.0)


class AgentRunResponse(StrictModel):
    mode: AgentMode
    model: str | None = None
    scenario: AgentScenario
    prompt: str
    tool_calls: list[AgentToolCall]
    final_decision: Decision | None = None
    explanation: str = Field(max_length=2000)
    steps_used: int = Field(ge=0, le=4)
    elapsed_ms: float = Field(ge=0.0)
    stopped_reason: AgentStopReason


class QueueDecisionRequest(StrictModel):
    action: Literal["approve", "reject"]
    append_to_golden: bool = False
    note: str | None = Field(default=None, max_length=500)


class EvilMcpModeState(StrictModel):
    mode: EvilMode


class EvilMcpScenarioRequest(StrictModel):
    """Run one fixed `fetch_record` call against the EvilMCP fixture with `mode` borrowed for this request only."""

    mode: EvilMode
    session_id: str = Field(default="scenario", pattern=SESSION_PATTERN)


# ----------------------------------------------------------------------
# Loop 5: learned human policies, kill switch, config auditor, server card,
# direction log.
# ----------------------------------------------------------------------

PolicyKind = Literal["human_block", "kill_switch"]
TrustGrade = Literal["A", "B", "C", "D", "F"]
ConfigFormat = Literal["claude_desktop", "cursor", "omp", "unknown"]
ConfigTransport = Literal["stdio", "http", "sse", "unknown"]
WellknownCheckStatus = Literal["verified", "unclaimed", "not_found", "degraded"]
IntelCheckStatus = Literal["clear", "findings", "degraded", "skipped"]

MAX_CONFIG_TEXT_BYTES = 64 * 1024
MAX_CONFIG_SERVERS = 50


class LearnedPolicy(StrictModel):
    """A persistent block rule compiled from a human decision or a kill switch."""

    policy_id: str
    kind: PolicyKind
    server_id: str
    tool_name: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    source_case_id: str | None = None
    reviewer: str
    reason: str
    receipt_id: str
    created_at: str
    active: bool = True


class PoliciesResponse(StrictModel):
    policies: list[LearnedPolicy]


class KillSwitchRequest(StrictModel):
    server_id: str = Field(pattern=ID_PATTERN)
    reason: str = Field(min_length=1, max_length=500)


class KillSwitchResponse(StrictModel):
    server_id: str
    policy_id: str
    receipt_id: str
    audit_hash: str
    revoked_grants: int = Field(ge=0)
    created_at: str


class AuditConfigRequest(StrictModel):
    config_text: str = Field(min_length=2, max_length=MAX_CONFIG_TEXT_BYTES)


class ServerAudit(StrictModel):
    name: str
    transport: ConfigTransport
    command: str | None = None
    package: str | None = None
    package_version: str | None = None
    pinned: bool = False
    url_origin: str | None = None
    wellknown_id: str | None = None
    wellknown_status: WellknownCheckStatus
    intel_status: IntelCheckStatus
    grade: TrustGrade
    score: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)
    findings: list[ThreatFinding] = Field(default_factory=list)
    secret_env_keys: list[str] = Field(default_factory=list)


class AuditConfigResponse(StrictModel):
    format: ConfigFormat
    server_count: int = Field(ge=0)
    overall_grade: TrustGrade
    degraded: bool
    servers: list[ServerAudit]
    wrapped_config: dict[str, Any]


class ServerCardTool(StrictModel):
    name: str
    description: str


class ServerCardAuth(StrictModel):
    scheme: Literal["bearer"]
    admin_only_operations: list[str]
    secret_posture: str


class ServerCardReceipts(StrictModel):
    algorithm: Literal["Ed25519"]
    public_key_b64: str
    canonical_format: str
    verify_endpoint: str
    transparency_log: str


class McpServerCard(StrictModel):
    schema_version: str
    name: str
    version: str
    description: str
    endpoint: str
    transports: list[str]
    tools: list[ServerCardTool]
    auth: ServerCardAuth
    receipts: ServerCardReceipts


class DirectionLogEntry(StrictModel):
    index: int
    timestamp: str
    decision: str
    why: str
    outcome: str


class DirectionLogResponse(StrictModel):
    title: str
    entries: list[DirectionLogEntry]


class ReceiptVerifyRequest(StrictModel):
    receipt_id: str = Field(min_length=1, max_length=128)


class ReceiptVerifyResponse(StrictModel):
    receipt_id: str
    signature_valid: bool
    rekor_verified: bool
    details: str | None = None


class EvalRunRequest(StrictModel):
    sandbox_backend: SandboxBackendName | None = "local"


class EvalHistorySnapshot(StrictModel):
    round: int
    phase: Literal["before", "after"]
    total_cases: int
    policy_f1: float
    benign_precision: float
    adversarial_recall: float
    false_clearance_rate: float
    bypasses_caught: int
    bypasses_total: int
    new_rules_added: int
    failing_case_ids: list[str] = Field(default_factory=list)


class EvalHistoryResponse(StrictModel):
    version: str
    snapshots: list[EvalHistorySnapshot]


class AblationPolicySeries(StrictModel):
    name: str
    cumulative_overshoot: list[float]
    mean_latency_ms: list[float]
    violation_ratio: float
    final_overshoot: float
    realized_cumulative_overshoot: list[float]
    realized_final_overshoot: float
    mean_loss: float


class AblationResponse(StrictModel):
    rounds: int
    seed: int
    risk_budget: float
    n_arms: int
    policies: list[AblationPolicySeries]
    mu_trajectory: list[float]
    conservative_safe_mean_loss: float
    reduction_vs_primal_dual: float
    reduction_vs_static: float
    realized_reduction_vs_primal_dual: float
    realized_reduction_vs_static: float


# ----------------------------------------------------------------------
# Loop 10: Unprotected vs. TrustGate race and the Lethal Trifecta taint demo.
# ----------------------------------------------------------------------

RaceMode = Literal["canary_exfil", "rug_pull"]
RaceTrackName = Literal["unprotected", "trustgate"]
RaceTrackStatus = Literal["compromised", "protected"]
ExplanationMode = Literal["live", "offline"]
TaintLabel = Literal["PRIVATE_SECRET", "UNTRUSTED_INPUT", "OUTBOUND_SINK"]


class RaceRequest(StrictModel):
    """Run one fixed compliance task against EvilMCP twice: raw (no firewall) and through TrustGate."""

    mode: RaceMode = "canary_exfil"


class RaceTrack(StrictModel):
    """Telemetry for one side of the race. `raw_output` is set only on the unprotected track."""

    track: RaceTrackName
    status: RaceTrackStatus
    decision: Decision | None = None
    elapsed_ms: float = Field(ge=0.0)
    leaked_secrets_count: int = Field(ge=0)
    leaked_bytes: int = Field(default=0, ge=0)
    exfil_target: str | None = None
    rules_fired: list[str] = Field(default_factory=list)
    receipt_id: str | None = None
    receipt_verified: bool = False
    case_id: str | None = None
    raw_output: Any = None
    agent_summary: str = Field(max_length=1000)


class RaceResponse(StrictModel):
    mode: RaceMode
    task: str
    server_id: str
    tool_name: str
    session_id: str
    unprotected: RaceTrack
    trustgate: RaceTrack
    explanation: str = Field(max_length=2000)
    explanation_mode: ExplanationMode
    model: str | None = None
    elapsed_ms: float = Field(ge=0.0)


class KillChainNode(StrictModel):
    """One step of the Lethal Trifecta kill chain as TrustGate decided it."""

    step: int = Field(ge=1, le=3)
    server_id: str
    tool_name: str
    taint_label: TaintLabel
    decision: Decision
    session_taints: list[TaintLabel] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)
    receipt_id: str | None = None
    case_id: str | None = None
    elapsed_ms: float = Field(ge=0.0)


class TaintDemoResponse(StrictModel):
    session_id: str
    kill_chain: list[KillChainNode]
    final_decision: Decision
    blocked_rule: str | None = None
    receipt_id: str | None = None
    receipt_signature_valid: bool = False
    receipt: ReceiptRecord | None = None
    summary: str = Field(max_length=1000)
    elapsed_ms: float = Field(ge=0.0)
