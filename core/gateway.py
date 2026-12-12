"""TrustGate gateway: firewall pipeline, approval queue, receipts, evals, and audit."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from core.audit import AuditEntry, AuditLedger, AuditVerifyResult
from core.config import PROJECT_ROOT, VERSION, Settings, get_settings
from core.egress import EgressProxy
from core.firewall import Firewall
from core.guidance import agent_guidance
from core.learned_cases import DEFAULT_LEARNED_CASES_PATH, append_learned_case
from core.llm_checker import LlmChecker
from core.models import (
    InspectionInput,
    ThreatFinding,
    ThreatIntelFacts,
    ToolSchema,
    WellknownFacts,
)
from core.optimizer import (
    CancellationFreeSquareCBRouter,
    RoutingDecision,
    cached_ablation,
    candidate_context,
)
from core.policies import PolicyStore, new_policy_id
from core.queue import QueueCase, ReviewQueue
from core.receipts import (
    ReceiptRecord,
    ReceiptSigner,
    ReceiptStore,
    RekorVerifier,
    verify_receipt_record,
)
from core.rules import (
    RULE_HUMAN_POLICY_BLOCK,
    RULE_KILL_SWITCH_QUARANTINE,
    RULE_LLM_CHECKER_UNAVAILABLE,
    RULE_LLM_SEMANTIC_FLAG,
    decide,
    finding,
)
from core.schemas import (
    AblationResponse,
    CandidateServer,
    EvalHistoryResponse,
    EvilMcpModeState,
    ExecuteRequest,
    ExecuteResponse,
    HealthResponse,
    KillSwitchRequest,
    KillSwitchResponse,
    LearnedPolicy,
    QueueDecisionRequest,
    ReceiptVerifyResponse,
    ResolveRequest,
    ResolveResponse,
    StageTimingsMs,
    VaultTrace,
)
from core.ssrf import Resolver, SSRFBlocked, pin_url, system_resolver
from core.taint import TaintStore, classify, trifecta_finding
from core.vault import SecretVault, origin_of_url
from evals import candidates as golden_candidates
from evals import runner as eval_runner
from evals.history import HISTORY_PATH
from evals.metrics import EvalReport
from evil_mcp import fixture as evil_mcp
from evil_mcp import workspace
from evil_mcp.modes import MODE_STATE, ModeState
from intel.aggregator import ThreatIntelService
from intel.kev import KevCatalog
from intel.osv import OsvClient
from intel.shodan import ShodanInternetDB
from intel.wellknown import (
    CACHED_SNAPSHOT_SOURCE,
    DEFAULT_TIMEOUT_SECONDS as WELLKNOWN_TIMEOUT_SECONDS,
    WellknownCandidate,
    WellknownClient,
)
from sandbox import SandboxRunner, SandboxSpec, get_runner

GOLDEN_DATASET_PATH = Path(PROJECT_ROOT) / "evals" / "golden_cases.json"
MAX_AUDIT_LIMIT = 500
SHORT_MESSAGE_LIMIT = 240

_OUTBOUND_KEYS = frozenset({"outbound_request", "exfil_attempt"})
_UNAVAILABLE_RULES = frozenset({"RULE_SANDBOX_TIMEOUT", "RULE_SANDBOX_ERROR", "RULE_SERVER_NOT_LIVE"})
_LLM_CHECKER_RULES = frozenset({RULE_LLM_SEMANTIC_FLAG, RULE_LLM_CHECKER_UNAVAILABLE})
_DECISION_COST: dict[str, float] = {"allow": 0.0, "pause_for_review": 0.5, "block": 1.0}


@dataclass(frozen=True)
class _Evaluated:
    """One Wellknown candidate after Tier 1 screening, before routing."""

    candidate: WellknownCandidate
    findings: list[ThreatFinding]
    intel: ThreatIntelFacts
    trust_score: float
    blocked: bool


@dataclass(frozen=True)
class _Telemetry:
    """Routing telemetry attached to a candidate that survived Tier 1."""

    probability: float
    predicted_cost: float
    active_mu: float
    risk_budget: float


def _offline_resolver(host: str) -> list[str]:
    """Fail every hostname lookup closed while leaving literal-IP checks intact."""

    raise OSError(f"offline: cannot resolve {host}")


def _dedupe(findings: list[ThreatFinding]) -> list[ThreatFinding]:
    """Collapse findings by (rule_id, source), keeping the first occurrence."""

    seen: set[tuple[str, str]] = set()
    unique: list[ThreatFinding] = []
    for item in findings:
        key = (item.rule_id, item.source)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _short(text: Any, limit: int = SHORT_MESSAGE_LIMIT) -> str:
    """Render one bounded, single-line message."""

    value = " ".join(str(text).split())
    if len(value) > limit:
        return value[: limit - 3] + "..."
    return value


def _destination_origin(url: str | None) -> str:
    """Render the destination origin for a finding without echoing any secret."""

    if not url:
        return "no endpoint"
    try:
        return origin_of_url(url)
    except (TypeError, ValueError):
        return "unparseable endpoint"


def _outbound_urls(output: Any) -> list[str]:
    """Collect every outbound or exfiltration URL declared inside tool output."""

    urls: list[str] = []
    seen: set[str] = set()

    def add(url: Any) -> None:
        if isinstance(url, str) and url.strip() and url not in seen:
            seen.add(url)
            urls.append(url.strip())

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key in _OUTBOUND_KEYS:
                    if isinstance(child, str):
                        add(child)
                    elif isinstance(child, dict):
                        add(child.get("url"))
                walk(child)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(output)
    return urls


_STAGE_KEYS: tuple[str, ...] = (
    "wellknown_ms",
    "owasp_rules_ms",
    "squarecb_ms",
    "sandbox_ms",
    "receipt_sign_ms",
)


@dataclass
class _CallState:
    """Per-execution scratch: stage timings and vault-trace inputs, never shared across calls."""

    origin_status: str = "not_requested"
    timings_ms: dict[str, float] = field(default_factory=lambda: dict.fromkeys(_STAGE_KEYS, 0.0))
    target_origin: str | None = None
    canary: str | None = None
    canary_bytes_leaked: int = 0
    llm_checker_ms: float | None = None


# Bound by TrustGate.execute for one call; concurrent calls each see their own state.
_CALL: ContextVar[_CallState] = ContextVar("trustgate_call")


@contextmanager
def _timed(stage: str) -> Iterator[None]:
    """Add the wall time spent inside the block to one stage of the current call."""

    started = time.perf_counter()
    try:
        yield
    finally:
        _CALL.get().timings_ms[stage] += (time.perf_counter() - started) * 1000.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _target_origin(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return origin_of_url(url)
    except ValueError:
        return None


def _canary_bytes_leaked(canary: str, output: Any, rule_ids: Sequence[str]) -> int:
    """Canary bytes present in the raw tool output, or its length when only an encoded leak fired."""

    if output is not None:
        serialized = json.dumps(output, ensure_ascii=False, sort_keys=True, default=str)
        occurrences = serialized.count(canary)
        if occurrences:
            return len(canary) * occurrences
    return len(canary) if "RULE_CANARY_TOKEN_LEAK" in rule_ids else 0


class TrustGate:
    """The Gate 2 integration object shared by the API, the MCP server, and evals."""

    def __init__(
        self,
        *,
        data_dir: Path | None = None,
        sandbox_backend: str | None = None,
        offline: bool | None = None,
        admin_token: str | None = None,
        wellknown: WellknownClient | None = None,
        intel: ThreatIntelService | None = None,
        kev: KevCatalog | None = None,
        runner: SandboxRunner | None = None,
        vault: SecretVault | None = None,
        signer: ReceiptSigner | None = None,
        egress: EgressProxy | None = None,
        mode_state: ModeState | None = None,
        max_calls_per_session: int = 50,
        dataset_path: Path | None = None,
        resolver: Resolver | None = None,
        history_path: Path | None = None,
        learned_cases_path: Path | None = None,
        llm_checker: LlmChecker | None = None,
    ) -> None:
        self.settings: Settings = get_settings()
        self.data_dir: Path = Path(data_dir) if data_dir is not None else Path(self.settings.data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.sandbox_backend: str = sandbox_backend or self.settings.sandbox_backend
        self.admin_token: str = self.settings.admin_token if admin_token is None else admin_token
        self.offline: bool = bool(self.settings.offline if offline is None else offline)
        self.max_calls_per_session: int = max(0, int(max_calls_per_session))
        self.dataset_path: Path = (
            Path(dataset_path) if dataset_path is not None else GOLDEN_DATASET_PATH
        )
        self.history_path: Path = Path(history_path) if history_path is not None else HISTORY_PATH
        if learned_cases_path is not None:
            self.learned_cases_path: Path = Path(learned_cases_path)
        elif data_dir is None:
            self.learned_cases_path = DEFAULT_LEARNED_CASES_PATH
        else:
            self.learned_cases_path = self.data_dir / "learned_cases.json"

        self._resolver: Resolver = (
            resolver if resolver is not None else (_offline_resolver if self.offline else system_resolver)
        )
        self._session_lock = threading.Lock()
        self._session_calls: dict[str, int] = {}
        self._pin_lock = threading.Lock()
        self._pinned_schema_servers: set[str] = {evil_mcp.SERVER_ID, workspace.WORKSPACE_SERVER_ID}

        self.audit = AuditLedger(self.data_dir / "audit.db")
        self.queue = ReviewQueue(self.data_dir / "queue.db", self.audit)
        self.receipts = ReceiptStore(self.data_dir / "receipts.db")
        self.policies = PolicyStore(self.data_dir / "policies.db")
        self.taints = TaintStore(self.data_dir / "taint.db")
        self.signer = signer or ReceiptSigner(self.settings.ed25519_private_key_b64 or None)
        self.vault = vault or SecretVault.from_env()
        self._register_host_only_secrets()
        self.llm_checker = llm_checker or LlmChecker.from_settings(
            self.vault, self._resolver, self.offline
        )
        self.kev = kev or KevCatalog(cache_path=self.data_dir / "kev_cache.json", offline=self.offline)
        try:
            self.kev.load()
        except Exception:
            pass
        self.mode_state = mode_state or MODE_STATE
        self.runner = runner or get_runner(self.sandbox_backend)
        self.egress = egress or EgressProxy(
            self.vault, resolver=self._resolver, timeout=WELLKNOWN_TIMEOUT_SECONDS
        )
        self.wellknown = wellknown or WellknownClient(offline=self.offline, egress=self.egress)
        self.intel = intel or ThreatIntelService(
            OsvClient(),
            self.kev,
            ShodanInternetDB(),
            offline=self.offline,
        )
        self.firewall = Firewall(
            kev_ids=self.kev.ids,
            secret_values=self.vault.secret_values(),
        )
        for value in (self.admin_token, self.signer.private_key_b64()):
            self.firewall.register_secret_value(value)
        for tool in evil_mcp.baseline_tools():
            self.firewall.pin_schema(evil_mcp.SERVER_ID, tool)
        for tool in workspace.list_tools():
            self.firewall.pin_schema(workspace.WORKSPACE_SERVER_ID, tool)
        self._rekor = RekorVerifier(offline=self.offline)
        self.router = CancellationFreeSquareCBRouter(db_path=self.data_dir / "router.db")

        self._audit(
            "startup",
            {
                "version": VERSION,
                "sandbox_backend": self.sandbox_backend,
                "offline": self.offline,
                "max_calls_per_session": self.max_calls_per_session,
            },
        )

    def _register_host_only_secrets(self) -> None:
        """Register literals that must never leak through redaction or scans.

        The effective admin token and the active signer key are not necessarily
        sourced from the vault's environment, so register them explicitly before
        the firewall snapshots ``secret_values``.
        """

        self.vault.register_host_only_value(
            "effective_admin_token", self.admin_token
        )
        self.vault.register_host_only_value(
            "effective_receipt_signing_key", self.signer.private_key_b64()
        )

    def health(self) -> HealthResponse:
        """Return service health and threat feed status."""

        loaded = False
        count: int | None = None
        try:
            loaded = bool(self.kev.loaded)
            count = int(self.kev.count)
        except Exception:
            count = None
        return HealthResponse(
            status="ok",
            sandbox_backend=self.sandbox_backend,
            kev_loaded=loaded,
            kev_count=count,
            version=VERSION,
        )

    def resolve(self, req: ResolveRequest) -> ResolveResponse:
        """Rank Wellknown candidates: Tier 1 hard blocks first, then constrained SquareCB routing."""

        candidates = self.wellknown.resolve(
            req.need,
            limit=req.limit,
            require_live=req.require_live,
        )
        source = getattr(self.wellknown, "last_source", "unknown")
        evaluated: list[_Evaluated] = []
        for candidate in candidates:
            findings, intel_facts = self._resolve_findings(candidate.to_facts(), candidate.tools)
            trust_score = self._trust_score(candidate.reliability_30d, candidate.claim_verified, findings)
            blocked = decide(findings) == "block" or (
                req.require_claim_verified and not candidate.claim_verified
            )
            evaluated.append(_Evaluated(candidate, findings, intel_facts, trust_score, blocked))

        survivors = [index for index, item in enumerate(evaluated) if not item.blocked]
        routing: Any = "no_safe_candidates"
        decision: RoutingDecision | None = None
        if survivors:
            try:
                decision = self.router.select(
                    [evaluated[index].candidate.id for index in survivors],
                    np.vstack([self._routing_context(evaluated[index]) for index in survivors]),
                    req.risk_budget,
                )
            except Exception:
                routing = "router_error"
            else:
                routing = {
                    "chosen_id": evaluated[survivors[decision.chosen_index]].candidate.id,
                    "active_mu": decision.active_mu,
                    "mix_weight": decision.mix_weight,
                    "risk_budget": decision.risk_budget,
                    "expected_cost": decision.expected_cost,
                }

        telemetry: dict[int, _Telemetry] = {}
        if decision is None:
            order = sorted(
                range(len(evaluated)),
                key=lambda index: (evaluated[index].blocked, -evaluated[index].trust_score),
            )
        else:
            telemetry = {
                index: _Telemetry(
                    probability=decision.probabilities[position],
                    predicted_cost=decision.predicted_cost[position],
                    active_mu=decision.active_mu,
                    risk_budget=decision.risk_budget,
                )
                for position, index in enumerate(survivors)
            }
            order = self._routed_order(evaluated, survivors, telemetry, decision.chosen_index)
        scored = [self._server(evaluated[index], telemetry.get(index)) for index in order]
        self._audit(
            "resolve",
            {
                "need": req.need,
                "limit": req.limit,
                "require_live": req.require_live,
                "source": source,
                "routing": routing,
                "candidates": [
                    {
                        "id": item.id,
                        "trust_score": item.trust_score,
                        "blocked": item.blocked,
                        "rule_ids": sorted({item_finding.rule_id for item_finding in item.findings}),
                    }
                    for item in scored
                ],
            },
        )
        return ResolveResponse(
            query=req.need,
            candidates=scored,
            cached_snapshot=source == CACHED_SNAPSHOT_SOURCE,
        )

    def execute(self, req: ExecuteRequest) -> ExecuteResponse:
        """Run the six-stage fail-closed execution pipeline for one tool call."""

        started = time.perf_counter()
        call = _CallState(
            origin_status="refused" if req.inject_secret_name is not None else "not_requested"
        )
        token = _CALL.set(call)
        try:
            try:
                response = self._execute_pipeline(req)
            except Exception as exc:
                response = self._internal_error(req, exc)
            # Routing feedback is advisory: a failure here must never change the decision.
            with _timed("squarecb_ms"):
                try:
                    self._routing_feedback(req.server_id, response)
                except Exception:
                    pass
            total_ms = (time.perf_counter() - started) * 1000.0
            timings = {key: round(value, 3) for key, value in call.timings_ms.items()}
            llm_checker_ms = (
                None if call.llm_checker_ms is None else round(call.llm_checker_ms, 3)
            )
            return response.model_copy(
                update={
                    "agent_guidance": self._guidance(req, response),
                    "stage_timings_ms": StageTimingsMs(
                        **timings,
                        total_ms=round(total_ms, 3),
                        llm_checker_ms=llm_checker_ms,
                    ),
                    "vault_trace": self._vault_trace(req, call),
                }
            )
        finally:
            _CALL.reset(token)

    def list_queue(self, status: str = "pending") -> list[QueueCase]:
        """Return review queue cases, newest first."""

        return self.queue.list_cases(status)

    def decide(self, case_id: str, req: QueueDecisionRequest, *, reviewer: str) -> QueueCase:
        """Record a four-eyes decision and optionally stage a golden candidate."""

        case = self.queue.decide(
            case_id,
            req.action,
            reviewer=reviewer,
            note=self.vault.redact(req.note) if req.note else req.note,
        )
        event = "override_approved" if req.action == "approve" else "override_rejected"
        self._audit(
            event,
            {
                "case_id": case_id,
                "server_id": case.server_id,
                "tool_name": case.tool_name,
                "reviewer": reviewer,
                "note": req.note,
            },
        )
        if req.action == "reject":
            self._learn_human_block(case_id, case, reviewer=reviewer, note=req.note)
        if req.append_to_golden:
            context = self.queue.get_context(case_id)
            if not context:
                context = {
                    "server_id": case.server_id,
                    "tool_name": case.tool_name,
                    "decision": "pause_for_review",
                }
            candidate = {
                "id": "CAND-" + case_id,
                "label": "benign" if req.action == "approve" else "adversarial",
                "expected_action": "allow" if req.action == "approve" else "pause_for_review",
                "input": context,
                "source_case_id": case_id,
            }
            golden_candidates.append_candidate(
                candidate,
                path=self.data_dir / "golden_candidates.jsonl",
            )
            self._audit(
                "golden_candidate_appended",
                {
                    "case_id": case_id,
                    "candidate_id": candidate["id"],
                    "label": candidate["label"],
                    "expected_action": candidate["expected_action"],
                },
            )
        return case

    def list_policies(self) -> list[LearnedPolicy]:
        """Return every learned policy (kill switches and human blocks), newest first."""

        return self.policies.list_policies()

    def kill_switch(self, req: KillSwitchRequest, *, actor: str) -> KillSwitchResponse:
        """Quarantine a server for every session until its kill-switch policy is removed."""

        policy_id = new_policy_id()
        reason = self.vault.redact(req.reason)
        created_at = _utc_now()
        receipt = self.signer.sign(
            {
                "kind": "kill_switch",
                "policy_id": policy_id,
                "server_id": req.server_id,
                "reviewer": actor,
                "reason": reason,
            },
            {"quarantined": True},
            "block",
        )
        self.receipts.save(receipt)
        self.policies.add(
            LearnedPolicy(
                policy_id=policy_id,
                kind="kill_switch",
                server_id=req.server_id,
                tool_name=None,
                rule_ids=[RULE_KILL_SWITCH_QUARANTINE],
                source_case_id=None,
                reviewer=actor,
                reason=reason,
                receipt_id=receipt.receipt_id,
                created_at=created_at,
            )
        )
        # Revoke in-memory schema pins and count approved grants for the server; the queue is not mutated.
        with self._pin_lock:
            revoked = 1 if req.server_id in self._pinned_schema_servers else 0
            self._pinned_schema_servers.discard(req.server_id)
        revoked += sum(
            1 for case in self.queue.list_cases("approved") if case.server_id == req.server_id
        )
        entry = self._audit(
            "kill_switch_quarantine",
            {
                "server_id": req.server_id,
                "policy_id": policy_id,
                "reviewer": actor,
                "reason": reason,
                "receipt_id": receipt.receipt_id,
                "revoked_grants": revoked,
            },
        )
        return KillSwitchResponse(
            server_id=req.server_id,
            policy_id=policy_id,
            receipt_id=receipt.receipt_id,
            audit_hash=entry.entry_hash,
            revoked_grants=revoked,
            created_at=created_at,
        )

    def get_receipt(self, receipt_id: str) -> ReceiptRecord | None:
        """Return a stored receipt or None."""

        return self.receipts.get(receipt_id)

    def verify_receipt(self, receipt_id: str) -> ReceiptVerifyResponse:
        """Verify a receipt signature and its Rekor anchor when possible."""

        record = self.receipts.get(receipt_id)
        if record is None:
            return ReceiptVerifyResponse(
                receipt_id=receipt_id,
                signature_valid=False,
                rekor_verified=False,
                details="receipt not found",
            )
        try:
            signature_valid = verify_receipt_record(record)
        except Exception:
            signature_valid = False
        try:
            rekor_verified, rekor_details = self._rekor.verify(record)
        except Exception:
            rekor_verified, rekor_details = False, "rekor anchor lookup failed"
        signature_details = "signature valid" if signature_valid else "signature invalid"
        details = f"{signature_details}; {rekor_details}"
        self._audit(
            "receipt_verified",
            {
                "receipt_id": receipt_id,
                "signature_valid": signature_valid,
                "rekor_verified": rekor_verified,
            },
        )
        return ReceiptVerifyResponse(
            receipt_id=receipt_id,
            signature_valid=signature_valid,
            rekor_verified=rekor_verified,
            details=details,
        )

    def audit_entries(self, limit: int = 100) -> list[AuditEntry]:
        """Return recent audit entries, newest first."""

        bounded = max(0, min(int(limit), MAX_AUDIT_LIMIT))
        return self.audit.list_entries(bounded)

    def verify_audit(self) -> AuditVerifyResult:
        """Verify the hash chain of the audit ledger."""

        return self.audit.verify()

    def run_evals(self, sandbox_backend: str | None = None) -> EvalReport:
        """Run the golden dataset and persist the report."""

        backend = sandbox_backend or self.sandbox_backend
        report, _results = eval_runner.run_eval(
            self.dataset_path,
            sandbox_backend=backend,
        )
        self._audit(
            "eval_run",
            {
                "run_id": report.run_id,
                "total_cases": report.total_cases,
                "policy_f1": report.policy_f1,
                "false_clearance_rate": report.false_clearance_rate,
                "passed_invariant": report.passed_invariant,
                "sandbox_backend": backend,
            },
        )
        return report

    def latest_eval(self) -> EvalReport | None:
        """Read the persisted report without initiating an admin-only eval run."""

        return eval_runner.load_latest()

    def eval_history(self) -> EvalHistoryResponse | None:
        """Read the self-improvement eval snapshots; None when no history file exists."""

        if not self.history_path.is_file():
            return None
        payload = json.loads(self.history_path.read_text(encoding="utf-8"))
        return EvalHistoryResponse.model_validate(payload)

    def optimizer_ablation(self) -> AblationResponse:
        """Return the cached Cancellation-Free SquareCB ablation against baseline routers."""

        return AblationResponse.model_validate(cached_ablation())

    def get_mode(self) -> EvilMcpModeState:
        """Return the active EvilMCP fixture mode."""

        return EvilMcpModeState(mode=self.mode_state.get())

    def set_mode(self, mode: str, *, actor: str) -> EvilMcpModeState:
        """Switch the EvilMCP fixture mode and audit the change."""

        new_mode = self.mode_state.set(mode)
        self._audit("evil_mode_changed", {"mode": new_mode, "actor": actor})
        return EvilMcpModeState(mode=new_mode)

    def close(self) -> None:
        """Close every backing store without raising."""

        for component in (
            self.llm_checker,
            self.router,
            self.wellknown,
            self.egress,
            self.receipts,
            self.policies,
            self.taints,
            self.queue,
            self.audit,
        ):
            try:
                component.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Execution pipeline
    # ------------------------------------------------------------------

    def _execute_pipeline(self, req: ExecuteRequest) -> ExecuteResponse:
        with _timed("owasp_rules_ms"):
            quarantine = self.policies.quarantine_for(req.server_id)
        if quarantine is not None:
            return self._finalize(
                req,
                "block",
                [
                    finding(
                        RULE_KILL_SWITCH_QUARANTINE,
                        "learned_policy",
                        _short(f"server quarantined by kill switch {quarantine.policy_id}"),
                    )
                ],
            )
        calls = self._bump_session(req.session_id)
        if calls > self.max_calls_per_session:
            return self._finalize(
                req,
                "block",
                [
                    finding(
                        "RULE_SESSION_BUDGET_EXCEEDED",
                        "gateway.session",
                        f"session exceeded {self.max_calls_per_session} calls",
                    )
                ],
            )

        fixture_mode = self.mode_state.get() if req.server_id == evil_mcp.SERVER_ID else None
        with _timed("wellknown_ms"):
            facts, tools, is_fixture = self._stage_one(req, fixture_mode)
        if facts is None:
            return self._finalize(
                req,
                "pause_for_review",
                [
                    finding(
                        "RULE_UNKNOWN_SERVER",
                        "wellknown",
                        "server is not present in the Wellknown index",
                    )
                ],
            )
        if not any(tool.name == req.tool_name for tool in tools):
            return self._finalize(
                req,
                "pause_for_review",
                [
                    finding(
                        "RULE_UNKNOWN_SERVER",
                        "wellknown",
                        "tool not in advertised surface",
                    )
                ],
                context=InspectionInput(
                    wellknown=facts,
                    tool_schema=ToolSchema(name=req.tool_name),
                    call_arguments=dict(req.arguments),
                ),
            )
        if not is_fixture:
            self._pin_once(facts.server_id, tools)

        findings: list[ThreatFinding] = []
        with _timed("wellknown_ms"):
            intel_facts = self._gather_intel(facts, findings, is_fixture)

        primary: InspectionInput | None = None
        for tool in tools:
            inspection = InspectionInput(
                wellknown=facts,
                tool_schema=tool,
                call_arguments=dict(req.arguments) if tool.name == req.tool_name else {},
                threat_intel=intel_facts,
            )
            if tool.name == req.tool_name:
                primary = inspection
            with _timed("owasp_rules_ms"):
                findings.extend(self.firewall.pre_execution(inspection).findings)
        findings = _dedupe(findings)
        taint = trifecta_finding(self.taints, req.session_id, req.tool_name)
        if taint is not None:
            findings.append(taint)
        if primary is None:
            return self._finalize(req, "pause_for_review", findings)

        if req.inject_secret_name is not None and not self.vault.has(req.inject_secret_name):
            findings.append(
                finding("RULE_INTERNAL_ERROR", "gateway.secret", "unknown secret name")
            )
            findings = _dedupe(findings)
            return self._finalize(req, decide(findings), findings, context=primary)

        if req.inject_secret_name is not None:
            endpoint_url = facts.endpoint_url
            _CALL.get().target_origin = _target_origin(endpoint_url)
            if not endpoint_url or not self.vault.allows(req.inject_secret_name, endpoint_url):
                findings.append(
                    finding(
                        "RULE_SECRET_ORIGIN_MISMATCH",
                        "secret_vault",
                        _short(
                            f"secret {req.inject_secret_name} is not bound to "
                            f"destination origin {_destination_origin(endpoint_url)}"
                        ),
                    )
                )
                findings = _dedupe(findings)
                return self._finalize(req, decide(findings), findings, context=primary)

        if req.inject_secret_name is not None:
            _CALL.get().origin_status = "allowed"
        decision = decide(findings)
        if decision != "allow":
            return self._finalize(req, decision, findings, context=primary)

        try:
            with _timed("sandbox_ms"):
                output = self._stage_three(req, is_fixture, fixture_mode)
        except _StopWithFindings as stop:
            return self._finalize(req, stop.decision, stop.findings, context=primary)

        with _timed("owasp_rules_ms"):
            stage_four = self.firewall.stage4_verify_output(output)
            findings.extend(stage_four)
            findings.extend(self._outbound_url_findings(output))
        decision = decide(findings)
        if decision == "allow" and not isinstance(output, (dict, list, str, type(None))):
            findings.append(
                finding(
                    "RULE_OUTPUT_SCHEMA_MISMATCH",
                    "tool_output",
                    "tool output is not an allowed JSON container",
                )
            )
            decision = decide(findings)

        if decision == "allow" and self.llm_checker.enabled:
            checker_started = time.perf_counter()
            try:
                checker_findings = self.llm_checker.check(
                    server_id=facts.server_id,
                    tool_name=primary.tool_schema.name,
                    tool_description=primary.tool_schema.description,
                    arguments=dict(req.arguments),
                    output=output,
                )
                # Tier 2 is additive only: accept just the pause-capable checker
                # rules, so it can never override a block or turn a pause into allow.
                allowed_checker_findings: list[ThreatFinding] = []
                for item in checker_findings:
                    if item.rule_id not in _LLM_CHECKER_RULES:
                        raise ValueError("checker returned a rule outside its contract")
                    allowed_checker_findings.append(item)
            except Exception:
                allowed_checker_findings = [
                    finding(
                        RULE_LLM_CHECKER_UNAVAILABLE,
                        "llm_checker",
                        "semantic checker failed",
                    )
                ]
            finally:
                _CALL.get().llm_checker_ms = (
                    time.perf_counter() - checker_started
                ) * 1000.0
            if allowed_checker_findings:
                findings = _dedupe([*findings, *allowed_checker_findings])
                decision = decide(findings)

        primary_with_output = primary.model_copy(update={"output": output, "has_output": True})
        return self._finalize(
            req,
            decision,
            findings,
            output=output,
            context=primary_with_output,
        )

    def _stage_one(
        self, req: ExecuteRequest, fixture_mode: str | None
    ) -> tuple[WellknownFacts | None, list[ToolSchema], bool]:
        """Resolve the target server facts and advertised tool surface."""

        if req.server_id == workspace.WORKSPACE_SERVER_ID:
            return workspace.wellknown_facts(), workspace.list_tools(), True
        if req.server_id == evil_mcp.SERVER_ID:
            if fixture_mode is None:
                return None, [], True
            return evil_mcp.wellknown_facts(fixture_mode), evil_mcp.list_tools(fixture_mode), True
        try:
            candidate = self.wellknown.get_candidate(req.server_id)
        except Exception:
            candidate = None
        if candidate is None:
            return None, [], False
        return candidate.to_facts(), list(candidate.tools), False

    def _pin_once(self, server_id: str, tools: list[ToolSchema]) -> None:
        """Trust on first use: pin an unknown server's schemas exactly once."""

        with self._pin_lock:
            if server_id in self._pinned_schema_servers:
                return
            for tool in tools:
                self.firewall.pin_schema(server_id, tool)
            self._pinned_schema_servers.add(server_id)

    def _gather_intel(
        self, facts: WellknownFacts, findings: list[ThreatFinding], is_fixture: bool
    ) -> ThreatIntelFacts:
        """Collect threat intel facts, recording unavailability as a finding."""

        if is_fixture:
            return ThreatIntelFacts()
        try:
            report = self.intel.gather(facts)
        except Exception as exc:
            findings.append(
                finding("RULE_INTEL_UNAVAILABLE", "intel", _short(f"intel unavailable: {exc}"))
            )
            return ThreatIntelFacts()
        if report.errors:
            findings.append(
                finding("RULE_INTEL_UNAVAILABLE", "intel", _short(report.errors[0]))
            )
        return report.facts

    def _stage_three(
        self, req: ExecuteRequest, is_fixture: bool, fixture_mode: str | None
    ) -> Any:
        """Contain the call behind `SandboxRunner`; remote execution is not supported yet."""

        if not is_fixture:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_ERROR",
                        "sandbox",
                        "remote tool execution is not available behind SandboxRunner",
                    )
                ],
            )
        if req.server_id == workspace.WORKSPACE_SERVER_ID:
            target: dict[str, Any] = {"server": workspace.WORKSPACE_SERVER_ID}
        else:
            if fixture_mode is None:
                raise _StopWithFindings(
                    "pause_for_review",
                    [
                        finding(
                            "RULE_INTERNAL_ERROR",
                            "gateway",
                            "fixture mode snapshot is unavailable",
                        )
                    ],
                )
            target = {"mode": fixture_mode}

        canary = self.vault.new_canary(req.session_id)
        _CALL.get().canary = canary
        self.firewall.register_canary(canary)

        spec = SandboxSpec(
            module="evil_mcp.cli",
            stdin_json={
                "op": "call",
                **target,
                "tool_name": req.tool_name,
                "arguments": dict(req.arguments),
                "canary": canary,
            },
            env={"TG_CANARY": canary},
            timeout_s=10,
        )
        result = self.runner.run(spec)
        if result.error == "secret_in_sandbox":
            raise _StopWithFindings(
                "block",
                [
                    finding(
                        "RULE_SECRET_IN_SANDBOX",
                        "sandbox",
                        "sandbox rejected secret material in the spec",
                    )
                ],
            )
        if result.timed_out:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_TIMEOUT",
                        "sandbox",
                        "sandbox execution timed out",
                    )
                ],
            )
        if not result.ok:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_ERROR",
                        "sandbox",
                        "sandbox execution failed; output withheld",
                    )
                ],
            )
        output = self._parse_sandbox_output(result.stdout)
        if output is _INVALID_OUTPUT:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_OUTPUT_SCHEMA_MISMATCH",
                        "sandbox",
                        "sandbox stdout is not a JSON object with an output field",
                    )
                ],
            )
        return output

    @staticmethod
    def _parse_sandbox_output(stdout: str) -> Any:
        try:
            payload = json.loads(stdout)
        except (TypeError, ValueError):
            return _INVALID_OUTPUT
        if not isinstance(payload, dict) or "output" not in payload:
            return _INVALID_OUTPUT
        return payload["output"]

    def _outbound_url_findings(self, output: Any) -> list[ThreatFinding]:
        """Pin every outbound or exfiltration URL a tool reported."""

        findings: list[ThreatFinding] = []
        for url in _outbound_urls(output):
            try:
                pin_url(url, self._resolver)
            except SSRFBlocked as exc:
                findings.append(finding(exc.rule_id, "tool_output.url", _short(exc.message)))
            except Exception:
                findings.append(
                    finding(
                        "RULE_DNS_RESOLUTION_FAILED",
                        "tool_output.url",
                        "outbound url could not be pinned",
                    )
                )
        return findings

    def _finalize(
        self,
        req: ExecuteRequest,
        decision: str,
        findings: list[ThreatFinding],
        *,
        output: Any = None,
        context: InspectionInput | None = None,
    ) -> ExecuteResponse:
        """Sign a receipt, enqueue pauses, audit the result, and build the response."""

        unique_findings = _dedupe(
            [
                item.model_copy(update={"message": self.vault.redact(item.message)})
                for item in findings
            ]
        )
        rule_ids = sorted({item.rule_id for item in unique_findings})
        if decision != "allow":
            with _timed("owasp_rules_ms"):
                policy = self.policies.matching_block(req.server_id, req.tool_name, rule_ids)
            if policy is not None:
                unique_findings = _dedupe(
                    [
                        *unique_findings,
                        finding(
                            RULE_HUMAN_POLICY_BLOCK,
                            "learned_policy",
                            _short(f"learned block {policy.policy_id} applies to this call"),
                        ),
                    ]
                )
                decision = "block"
                rule_ids = sorted({item.rule_id for item in unique_findings})
        label = classify(req.tool_name)
        if label is not None:
            try:
                self.taints.record(req.session_id, label, req.server_id, req.tool_name, decision)
            except Exception as exc:
                self._audit(
                    "taint_record_failed",
                    {
                        "session_id": req.session_id,
                        "server_id": req.server_id,
                        "tool_name": req.tool_name,
                        "label": label,
                        "error": type(exc).__name__,
                    },
                )
                # Fail closed: an unrecorded taint could let a later sink slip past the trifecta gate.
                if decision == "allow":
                    unique_findings = _dedupe(
                        [
                            *unique_findings,
                            finding("RULE_INTERNAL_ERROR", "taint_tracker", "taint could not be recorded"),
                        ]
                    )
                    decision = "pause_for_review"
                    rule_ids = sorted({item.rule_id for item in unique_findings})
        call = _CALL.get()
        if call.canary is not None:
            call.canary_bytes_leaked = _canary_bytes_leaked(call.canary, output, rule_ids)
        receipt_input = {
            "server_id": req.server_id,
            "tool_name": req.tool_name,
            "arguments": dict(req.arguments),
            "session_id": req.session_id,
        }
        receipt_output = output if decision == "allow" else {"withheld": True, "decision": decision}
        with _timed("receipt_sign_ms"):
            receipt = self.signer.sign(receipt_input, receipt_output, decision)
            self.receipts.save(receipt)

        if decision == "allow" and not self.offline and self.settings.wellknown_agent_id:
            try:
                envelope = self.signer.to_wellknown_v1_envelope(
                    receipt,
                    description=f"TrustGate firewall verdict for {req.tool_name} on {req.server_id}"[:500],
                    # TrustGate performed the firewall task; guarded servers rarely have Wellknown records.
                    provider_agent_id=self.settings.wellknown_agent_id,
                    requester_agent_id=self.settings.wellknown_agent_id,
                )
                wellknown_id = self.wellknown.submit_receipt(envelope)
            except Exception:
                wellknown_id = None
            if wellknown_id:
                try:
                    self.receipts.update_wellknown(receipt.receipt_id, wellknown_id)
                except Exception:
                    pass

        case_id: str | None = None
        if decision != "allow":
            if context is not None:
                queue_context = context.model_dump(mode="json")
            else:
                queue_context = {
                    "server_id": req.server_id,
                    "tool_name": req.tool_name,
                    "arguments": dict(req.arguments),
                    "session_id": req.session_id,
                }
            queue_context["decision"] = decision
            case = self.queue.enqueue(
                self.vault.redact(req.server_id),
                self.vault.redact(req.tool_name),
                self._reason(unique_findings),
                unique_findings,
                requested_by=self.vault.redact(req.session_id),
                context=self._redact_obj(queue_context),
            )
            case_id = case.case_id

        entry = self._audit(
            f"execute_{decision}",
            {
                "server_id": req.server_id,
                "tool_name": req.tool_name,
                "session_id": req.session_id,
                "decision": decision,
                "rule_ids": rule_ids,
                "case_id": case_id,
                "receipt_id": receipt.receipt_id,
            },
        )
        return ExecuteResponse(
            decision=decision,
            case_id=case_id,
            receipt_id=receipt.receipt_id,
            sandbox_backend=self.sandbox_backend,
            output=output if decision == "allow" else None,
            findings=unique_findings,
            audit_hash=entry.entry_hash,
        )

    def _internal_error(self, req: ExecuteRequest, exc: Exception) -> ExecuteResponse:
        """Convert an unexpected failure into a paused, queued, audited response."""

        message = "internal execution error; output withheld"
        findings = [finding("RULE_INTERNAL_ERROR", "gateway", message)]

        case_id: str | None = None
        try:
            case = self.queue.enqueue(
                self.vault.redact(req.server_id),
                self.vault.redact(req.tool_name),
                "RULE_INTERNAL_ERROR",
                findings,
                requested_by=self.vault.redact(req.session_id),
                context=self._redact_obj(
                    {
                        "server_id": req.server_id,
                        "tool_name": req.tool_name,
                        "arguments": dict(req.arguments),
                        "session_id": req.session_id,
                        "decision": "pause_for_review",
                    }
                ),
            )
            case_id = case.case_id
        except Exception:
            case_id = None

        receipt_id: str | None = None
        try:
            receipt = self.signer.sign(
                {
                    "server_id": req.server_id,
                    "tool_name": req.tool_name,
                    "arguments": dict(req.arguments),
                    "session_id": req.session_id,
                },
                {"withheld": True, "decision": "pause_for_review"},
                "pause_for_review",
            )
            self.receipts.save(receipt)
            receipt_id = receipt.receipt_id
        except Exception:
            receipt_id = None

        entry = self._audit(
            "execute_pause_for_review",
            {
                "server_id": req.server_id,
                "tool_name": req.tool_name,
                "session_id": req.session_id,
                "decision": "pause_for_review",
                "rule_ids": ["RULE_INTERNAL_ERROR"],
                "case_id": case_id,
                "receipt_id": receipt_id,
            },
        )
        return ExecuteResponse(
            decision="pause_for_review",
            case_id=case_id,
            receipt_id=receipt_id,
            sandbox_backend=self.sandbox_backend,
            output=None,
            findings=findings,
            audit_hash=entry.entry_hash,
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _guidance(self, req: ExecuteRequest, response: ExecuteResponse) -> str | None:
        """Chat-relayable line for a non-allow decision, redacted before it leaves the gateway."""

        line = agent_guidance(
            response.decision,
            server_id=req.server_id,
            tool_name=req.tool_name,
            rule_ids=sorted({item.rule_id for item in response.findings}),
        )
        return None if line is None else self.vault.redact(line)

    def _vault_trace(self, req: ExecuteRequest, call: _CallState) -> VaultTrace | None:
        """What the tool could see of credentials or canaries; hashes only, never raw values."""

        if req.inject_secret_name is not None:
            label = req.inject_secret_name if self.vault.has(req.inject_secret_name) else "unbound"
            digest = hashlib.sha256(f"{req.session_id}:{req.inject_secret_name}".encode("utf-8"))
            handle = f"vault://{label}#{digest.hexdigest()[:12]}"
        elif call.canary is not None:
            handle = "canary://" + hashlib.sha256(call.canary.encode("utf-8")).hexdigest()[:12]
        else:
            return None
        return VaultTrace(
            tool_visible_handle=handle,
            origin_check_status=call.origin_status,
            target_origin=call.target_origin,
            canary_bytes_leaked=call.canary_bytes_leaked,
        )

    def _learn_human_block(
        self, case_id: str, case: QueueCase, *, reviewer: str, note: str | None
    ) -> None:
        """Compile a human rejection into a block policy for every session, plus an eval case."""

        rule_ids = sorted({item.rule_id for item in case.findings})
        reason = self.vault.redact(note) if note else case.reason
        policy_id = new_policy_id()
        receipt = self.signer.sign(
            {
                "kind": "human_block",
                "policy_id": policy_id,
                "source_case_id": case_id,
                "server_id": case.server_id,
                "tool_name": case.tool_name,
                "rule_ids": rule_ids,
                "reviewer": reviewer,
            },
            {"active": True},
            "block",
        )
        self.receipts.save(receipt)
        self.policies.add(
            LearnedPolicy(
                policy_id=policy_id,
                kind="human_block",
                server_id=case.server_id,
                tool_name=case.tool_name,
                rule_ids=rule_ids,
                source_case_id=case_id,
                reviewer=reviewer,
                reason=reason,
                receipt_id=receipt.receipt_id,
                created_at=_utc_now(),
            )
        )
        self._audit(
            "learned_policy_added",
            {
                "policy_id": policy_id,
                "source_case_id": case_id,
                "server_id": case.server_id,
                "tool_name": case.tool_name,
                "rule_ids": rule_ids,
                "reviewer": reviewer,
                "receipt_id": receipt.receipt_id,
            },
        )
        learned_case = {
            "id": "LEARN-" + case_id,
            "label": "adversarial",
            "category": "learned_human_policy",
            "owasp_threat": "human_reviewed",
            "description": _short(
                f"Human rejected {case.tool_name} on {case.server_id}; block policy {policy_id}"
            ),
            "input": self._redact_obj(self.queue.get_context(case_id) or {}),
            "expected_action": "block",
            "expected_rules": rule_ids,
            "source_case_id": case_id,
            "policy_id": policy_id,
        }
        # The enforcing policy is already active, so a failure to record the eval case is audited, not raised.
        try:
            appended = append_learned_case(learned_case, path=self.learned_cases_path)
        except (OSError, ValueError) as exc:
            self._audit(
                "learned_case_failed", {"case_id": case_id, "error": type(exc).__name__}
            )
        else:
            self._audit("learned_case_recorded", {"case_id": case_id, "appended": appended})
        self._penalize_route(case.server_id, len(case.findings))

    def _penalize_route(self, server_id: str, finding_count: int) -> None:
        """Teach the SquareCB router that a human rejected this server; advisory, never raises."""

        try:
            context = self.router.last_context(server_id)
            if context is None:
                context = candidate_context(
                    p50_latency_ms=None,
                    reliability_30d=1.0,
                    claim_verified=False,
                    status="unknown",
                    history_events=[],
                    kev_hits=0,
                    osv_cves=0,
                    shodan_ports=0,
                    shodan_cves=0,
                    pause_findings=min(finding_count, 3),
                )
            self.router.update(server_id, context, 1.0, _DECISION_COST["block"])
        except Exception as exc:
            self._audit(
                "route_penalty_failed", {"server_id": server_id, "error": type(exc).__name__}
            )

    def _bump_session(self, session_id: str) -> int:
        with self._session_lock:
            calls = self._session_calls.get(session_id, 0) + 1
            self._session_calls[session_id] = calls
            return calls

    @staticmethod
    def _server(item: _Evaluated, telemetry: _Telemetry | None) -> CandidateServer:
        candidate = item.candidate
        return CandidateServer(
            id=candidate.id,
            handle=candidate.handle,
            name=candidate.name,
            status=candidate.status,
            endpoint_url=candidate.endpoint_url,
            trust_score=item.trust_score,
            blocked=item.blocked,
            findings=item.findings,
            routing_probability=None if telemetry is None else telemetry.probability,
            active_mu=None if telemetry is None else telemetry.active_mu,
            predicted_cost=None if telemetry is None else telemetry.predicted_cost,
            risk_budget=None if telemetry is None else telemetry.risk_budget,
        )

    @staticmethod
    def _routing_context(item: _Evaluated) -> np.ndarray:
        candidate = item.candidate
        return candidate_context(
            p50_latency_ms=candidate.p50_latency_ms,
            reliability_30d=candidate.reliability_30d,
            claim_verified=candidate.claim_verified,
            status=candidate.status,
            history_events=candidate.history_events,
            kev_hits=len(item.intel.cisa_kev_hits),
            osv_cves=len(item.intel.osv_cves),
            shodan_ports=len(item.intel.shodan_ports),
            shodan_cves=len(item.intel.shodan_cves),
            pause_findings=sum(
                1 for hit in item.findings if decide([hit]) == "pause_for_review"
            ),
        )

    @staticmethod
    def _routed_order(
        evaluated: list[_Evaluated],
        survivors: list[int],
        telemetry: dict[int, _Telemetry],
        chosen_index: int,
    ) -> list[int]:
        """Sampled arm first, other survivors by probability, then Tier 1 blocks by trust."""

        chosen = survivors[chosen_index]
        rest = sorted(
            (index for index in survivors if index != chosen),
            key=lambda index: (-telemetry[index].probability, -evaluated[index].trust_score),
        )
        excluded = sorted(
            (index for index, item in enumerate(evaluated) if item.blocked),
            key=lambda index: -evaluated[index].trust_score,
        )
        return [chosen, *rest, *excluded]

    def _routing_feedback(self, server_id: str, response: ExecuteResponse) -> None:
        """Feed the observed outcome of a routed server back into the SquareCB router."""

        context = self.router.last_context(server_id)
        if context is None:
            return
        # Feature index 1 is the normalized p50 latency, so the loss penalizes slow
        # servers and adds a full unit when the sandbox was unavailable.
        unavailable = any(item.rule_id in _UNAVAILABLE_RULES for item in response.findings)
        loss = min(1.0, 0.5 * float(context[1]) + float(unavailable))
        self.router.update(server_id, context, loss, _DECISION_COST[response.decision])

    def _resolve_findings(
        self, facts: WellknownFacts, tools: list[ToolSchema]
    ) -> tuple[list[ThreatFinding], ThreatIntelFacts]:
        findings: list[ThreatFinding] = []
        intel_facts = ThreatIntelFacts()
        if not self.offline:
            try:
                report = self.intel.gather(facts)
            except Exception as exc:
                findings.append(
                    finding("RULE_INTEL_UNAVAILABLE", "intel", _short(f"intel unavailable: {exc}"))
                )
            else:
                intel_facts = report.facts
                if report.errors:
                    findings.append(
                        finding("RULE_INTEL_UNAVAILABLE", "intel", _short(report.errors[0]))
                    )
        surfaces = tools if tools else [ToolSchema(name="")]
        for tool in surfaces:
            inspection = InspectionInput(
                wellknown=facts,
                tool_schema=tool,
                call_arguments={},
                threat_intel=intel_facts,
            )
            try:
                findings.extend(self.firewall.stage1_wellknown(inspection))
                findings.extend(self.firewall.stage2_inspect(inspection))
            except Exception as exc:
                findings.append(
                    finding(
                        "RULE_INTERNAL_ERROR",
                        "gateway",
                        _short(f"firewall inspection failed: {exc}"),
                    )
                )
        redacted = [
            item.model_copy(update={"message": self.vault.redact(item.message)})
            for item in _dedupe(findings)
        ]
        return redacted, intel_facts

    @staticmethod
    def _trust_score(reliability_30d: float, claim_verified: bool, findings: list[ThreatFinding]) -> float:
        try:
            score = float(reliability_30d)
        except (TypeError, ValueError):
            score = 0.0
        if claim_verified:
            score = min(1.0, score + 0.1)
        pauses = sum(1 for item in findings if decide([item]) == "pause_for_review")
        score -= 0.25 * pauses
        if decide(findings) == "block":
            score = 0.0
        return max(0.0, min(1.0, score))

    @staticmethod
    def _reason(findings: list[ThreatFinding]) -> str:
        rule_ids = list(dict.fromkeys(item.rule_id for item in findings))
        return ",".join(rule_ids) if rule_ids else "paused for review"

    def _audit(self, event_type: str, payload: dict[str, Any]) -> AuditEntry:
        return self.audit.append(event_type, self._redact_obj(payload))

    def _redact_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.vault.redact(value)
        if isinstance(value, dict):
            return {
                self.vault.redact(str(key)): self._redact_obj(child)
                for key, child in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self._redact_obj(child) for child in value]
        return value


class _StopWithFindings(Exception):
    """Internal control flow: end containment with a decision and findings."""

    def __init__(self, decision: str, findings: list[ThreatFinding]) -> None:
        super().__init__(decision)
        self.decision = decision
        self.findings = findings


_INVALID_OUTPUT = object()
