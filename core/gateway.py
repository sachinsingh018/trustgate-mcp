"""TrustGate gateway: firewall pipeline, approval queue, receipts, evals, and audit."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from core.audit import AuditEntry, AuditLedger, AuditVerifyResult
from core.config import PROJECT_ROOT, VERSION, Settings, get_settings
from core.egress import EgressError, EgressProxy
from core.firewall import Firewall
from core.models import (
    InspectionInput,
    ThreatFinding,
    ThreatIntelFacts,
    ToolSchema,
    WellknownFacts,
)
from core.queue import QueueCase, ReviewQueue
from core.receipts import (
    ReceiptRecord,
    ReceiptSigner,
    ReceiptStore,
    RekorVerifier,
    verify_receipt_record,
)
from core.rules import decide, finding
from core.schemas import (
    CandidateServer,
    EvilMcpModeState,
    ExecuteRequest,
    ExecuteResponse,
    HealthResponse,
    QueueDecisionRequest,
    ReceiptVerifyResponse,
    ResolveRequest,
    ResolveResponse,
)
from core.ssrf import Resolver, SSRFBlocked, pin_url, system_resolver
from core.vault import SecretVault, origin_of_url
from evals import candidates as golden_candidates
from evals import runner as eval_runner
from evals.metrics import EvalReport
from evil_mcp import fixture as evil_mcp
from evil_mcp.modes import MODE_STATE, ModeState
from intel.aggregator import ThreatIntelService
from intel.kev import KevCatalog
from intel.osv import OsvClient
from intel.shodan import ShodanInternetDB
from intel.wellknown import WellknownClient
from sandbox import SandboxRunner, SandboxSpec, get_runner

GOLDEN_DATASET_PATH = Path(PROJECT_ROOT) / "evals" / "golden_cases.json"
MAX_AUDIT_LIMIT = 500
SHORT_MESSAGE_LIMIT = 240

_OUTBOUND_KEYS = frozenset({"outbound_request", "exfil_attempt"})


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

        self._resolver: Resolver = (
            resolver if resolver is not None else (_offline_resolver if self.offline else system_resolver)
        )
        self._session_lock = threading.Lock()
        self._session_calls: dict[str, int] = {}
        self._pin_lock = threading.Lock()
        self._pinned_schema_servers: set[str] = {evil_mcp.SERVER_ID}

        self.audit = AuditLedger(self.data_dir / "audit.db")
        self.queue = ReviewQueue(self.data_dir / "queue.db", self.audit)
        self.receipts = ReceiptStore(self.data_dir / "receipts.db")
        self.signer = signer or ReceiptSigner(self.settings.ed25519_private_key_b64 or None)
        self.vault = vault or SecretVault.from_env()
        self.kev = kev or KevCatalog(cache_path=self.data_dir / "kev_cache.json", offline=self.offline)
        try:
            self.kev.load()
        except Exception:
            pass
        self.mode_state = mode_state or MODE_STATE
        self.runner = runner or get_runner(self.sandbox_backend)
        self.wellknown = wellknown or WellknownClient(offline=self.offline)
        self.intel = intel or ThreatIntelService(
            OsvClient(),
            self.kev,
            ShodanInternetDB(),
            offline=self.offline,
        )
        self.egress = egress or EgressProxy(self.vault, resolver=self._resolver)
        self.firewall = Firewall(
            kev_ids=self.kev.ids,
            secret_values=self.vault.secret_values(),
        )
        for tool in evil_mcp.baseline_tools():
            self.firewall.pin_schema(evil_mcp.SERVER_ID, tool)
        self._rekor = RekorVerifier(offline=self.offline)

        self._audit(
            "startup",
            {
                "version": VERSION,
                "sandbox_backend": self.sandbox_backend,
                "offline": self.offline,
                "max_calls_per_session": self.max_calls_per_session,
            },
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
        """Rank Wellknown candidates by trust, firewall findings, and threat intel."""

        candidates = self.wellknown.resolve(
            req.need,
            limit=req.limit,
            require_live=req.require_live,
        )
        scored: list[CandidateServer] = []
        for candidate in candidates:
            findings = self._resolve_findings(candidate.to_facts(), candidate.tools)
            trust_score = self._trust_score(candidate.reliability_30d, candidate.claim_verified, findings)
            blocked = decide(findings) == "block"
            scored.append(
                CandidateServer(
                    id=candidate.id,
                    handle=candidate.handle,
                    name=candidate.name,
                    status=candidate.status,
                    endpoint_url=candidate.endpoint_url,
                    trust_score=trust_score,
                    blocked=blocked,
                    findings=findings,
                )
            )
        scored.sort(key=lambda item: (item.blocked, -item.trust_score))
        self._audit(
            "resolve",
            {
                "need": req.need,
                "limit": req.limit,
                "require_live": req.require_live,
                "source": getattr(self.wellknown, "last_source", "unknown"),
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
        return ResolveResponse(query=req.need, candidates=scored)

    def execute(self, req: ExecuteRequest) -> ExecuteResponse:
        """Run the six-stage fail-closed execution pipeline for one tool call."""

        try:
            return self._execute_pipeline(req)
        except Exception as exc:
            return self._internal_error(req, exc)

    def list_queue(self, status: str = "pending") -> list[QueueCase]:
        """Return review queue cases, newest first."""

        return self.queue.list_cases(status)

    def decide(self, case_id: str, req: QueueDecisionRequest, *, reviewer: str) -> QueueCase:
        """Record a four-eyes decision and optionally stage a golden candidate."""

        case = self.queue.decide(
            case_id,
            req.action,
            reviewer=reviewer,
            note=req.note,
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
        eval_runner.save_latest(report)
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

    def latest_eval(self) -> EvalReport:
        """Return the persisted eval report, running the eval when none exists."""

        report = eval_runner.load_latest()
        if report is None:
            report = self.run_evals()
        return report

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

        for component in (self.egress, self.receipts, self.queue, self.audit):
            try:
                component.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Execution pipeline
    # ------------------------------------------------------------------

    def _execute_pipeline(self, req: ExecuteRequest) -> ExecuteResponse:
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

        facts, tools, is_fixture = self._stage_one(req)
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
            findings.extend(self.firewall.pre_execution(inspection).findings)
        findings = _dedupe(findings)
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

        decision = decide(findings)
        if decision != "allow":
            return self._finalize(req, decision, findings, context=primary)

        try:
            output = self._stage_three(req, facts, is_fixture)
        except _StopWithFindings as stop:
            return self._finalize(req, stop.decision, stop.findings, context=primary)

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

        primary_with_output = primary.model_copy(update={"output": output, "has_output": True})
        return self._finalize(
            req,
            decision,
            findings,
            output=output,
            context=primary_with_output,
        )

    def _stage_one(
        self, req: ExecuteRequest
    ) -> tuple[WellknownFacts | None, list[ToolSchema], bool]:
        """Resolve the target server facts and advertised tool surface."""

        if req.server_id == evil_mcp.SERVER_ID:
            mode = self.mode_state.get()
            return evil_mcp.wellknown_facts(mode), evil_mcp.list_tools(mode), True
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
        self, req: ExecuteRequest, facts: WellknownFacts, is_fixture: bool
    ) -> Any:
        """Contain the call in a sandbox or hand it to the egress proxy."""

        canary = self.vault.new_canary(req.session_id)
        self.firewall.register_canary(canary)

        if is_fixture:
            mode = self.mode_state.get()
            spec = SandboxSpec(
                module="evil_mcp.cli",
                stdin_json={
                    "op": "call",
                    "mode": mode,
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
                            _short(result.error or "sandbox execution failed"),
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

        endpoint_url = facts.endpoint_url
        if not endpoint_url:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_ERROR",
                        "egress",
                        "server has no usable endpoint",
                    )
                ],
            )
        request_body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": req.tool_name, "arguments": dict(req.arguments)},
        }
        try:
            response = self.egress.request(
                "POST",
                endpoint_url,
                secret_name=req.inject_secret_name,
                json=request_body,
            )
        except SSRFBlocked as exc:
            blocked = finding(exc.rule_id, "egress", _short(exc.message))
            raise _StopWithFindings(decide([blocked]), [blocked]) from exc
        except EgressError as exc:
            raise _StopWithFindings(
                "pause_for_review",
                [finding("RULE_SANDBOX_ERROR", "egress", _short(exc))],
            ) from exc
        except Exception as exc:
            raise _StopWithFindings(
                "pause_for_review",
                [finding("RULE_SANDBOX_ERROR", "egress", _short(exc))],
            ) from exc

        if response.status_code >= 400:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_ERROR",
                        "egress",
                        f"upstream returned HTTP {response.status_code}",
                    )
                ],
            )
        try:
            payload = response.json()
        except Exception as exc:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_OUTPUT_SCHEMA_MISMATCH",
                        "egress",
                        "upstream response is not JSON",
                    )
                ],
            ) from exc
        if not isinstance(payload, dict):
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_OUTPUT_SCHEMA_MISMATCH",
                        "egress",
                        "upstream response is not a JSON object",
                    )
                ],
            )
        if "error" in payload:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_SANDBOX_ERROR",
                        "egress",
                        "upstream returned a JSON-RPC error",
                    )
                ],
            )
        if "result" not in payload:
            raise _StopWithFindings(
                "pause_for_review",
                [
                    finding(
                        "RULE_OUTPUT_SCHEMA_MISMATCH",
                        "egress",
                        "upstream response has no result field",
                    )
                ],
            )
        return payload["result"]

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
        receipt_input = {
            "server_id": req.server_id,
            "tool_name": req.tool_name,
            "arguments": dict(req.arguments),
            "session_id": req.session_id,
        }
        receipt_output = output if decision == "allow" else {"withheld": True, "decision": decision}
        receipt = self.signer.sign(receipt_input, receipt_output, decision)
        self.receipts.save(receipt)

        if decision == "allow" and not self.offline:
            try:
                wellknown_id = self.wellknown.submit_receipt(receipt.model_dump(mode="json"))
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
                req.server_id,
                req.tool_name,
                self._reason(unique_findings),
                unique_findings,
                requested_by=req.session_id,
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

        message = _short(self.vault.redact(str(exc)) or "internal error")
        findings = [finding("RULE_INTERNAL_ERROR", "gateway", message)]

        case_id: str | None = None
        try:
            case = self.queue.enqueue(
                req.server_id,
                req.tool_name,
                "RULE_INTERNAL_ERROR",
                findings,
                requested_by=req.session_id,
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

    def _bump_session(self, session_id: str) -> int:
        with self._session_lock:
            calls = self._session_calls.get(session_id, 0) + 1
            self._session_calls[session_id] = calls
            return calls

    def _resolve_findings(
        self, facts: WellknownFacts, tools: list[ToolSchema]
    ) -> list[ThreatFinding]:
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
        return [
            item.model_copy(update={"message": self.vault.redact(item.message)})
            for item in _dedupe(findings)
        ]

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
