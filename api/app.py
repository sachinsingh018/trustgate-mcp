"""FastAPI control tower API for TrustGate; routes mirror openapi.yaml."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agent.demo_agent import AgentUnavailable, DemoAgent
from agent.race import run_race
from api.auth import require_admin
from api.ratelimit import SlidingWindowLimiter, rate_limit
from core.audit import AuditEntry
from core.config import PROJECT_ROOT, VERSION, load_host_environment
from core.config_auditor import audit_mcp_config
from core.taint import run_lethal_trifecta_demo
from core.direction_log import load_direction_log
from core.models import StrictModel
from core.queue import QueueCase
from core.receipts import ReceiptRecord
from core.schemas import (
    AblationResponse,
    AgentRunRequest,
    AgentRunResponse,
    AuditConfigRequest,
    AuditConfigResponse,
    DirectionLogResponse,
    EvalHistoryResponse,
    EvilMcpModeState,
    EvilMcpScenarioRequest,
    EvalRunRequest,
    ExecuteRequest,
    ExecuteResponse,
    HealthResponse,
    KillSwitchRequest,
    KillSwitchResponse,
    McpServerCard,
    PoliciesResponse,
    QueueDecisionRequest,
    QueueStatusFilter,
    RaceRequest,
    RaceResponse,
    ReceiptVerifyRequest,
    ReceiptVerifyResponse,
    ResolveRequest,
    ResolveResponse,
    TaintDemoResponse,
)
from core.server_card import build_server_card
from evals.metrics import EvalReport
from evil_mcp import SERVER_ID as EVIL_MCP_SERVER_ID
from intel.errors import IntelUnavailable

if TYPE_CHECKING:
    from core.gateway import TrustGate

MAX_BODY_BYTES = 256 * 1024
UI_DIST_DEFAULT = Path(__file__).resolve().parent.parent / "ui" / "dist"
DIRECTION_LOG_DEFAULT = Path(PROJECT_ROOT) / "DIRECTION_LOG.md"
CORS_ALLOW_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
RATE_LIMITED = {429: {"description": "Rate limit exceeded"}}
ADMIN_ERRORS = {401: {"description": "Invalid or missing admin token"}, **RATE_LIMITED}


class QueueListResponse(StrictModel):
    cases: list[QueueCase]


class AuditListResponse(StrictModel):
    entries: list[AuditEntry]


class AuditVerifyResponse(StrictModel):
    valid: bool
    total_entries: int
    broken_seq: int | None


def _declared_content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name.lower() == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None
    return None


async def _send_json(send: Send, status_code: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """Reject HTTP request bodies above `max_bytes` with 413 (declared and actual)."""

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _declared_content_length(scope)
        if declared is not None and declared > self.max_bytes:
            await _send_json(send, 413, {"detail": "request body too large"})
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            total += len(body)
            if total > self.max_bytes:
                await _send_json(send, 413, {"detail": "request body too large"})
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        payload = b"".join(chunks)
        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if replayed:
                # Body already delivered: defer to the real channel so streaming responses
                # (FileResponse disconnect listeners) block until http.disconnect instead of spinning.
                return await receive()
            replayed = True
            return {"type": "http.request", "body": payload, "more_body": False}

        await self.app(scope, replay_receive, send)


def _mount_root_file(app: FastAPI, path: Path) -> None:
    @app.get("/" + path.name, include_in_schema=False)
    def serve_root_file() -> FileResponse:
        return FileResponse(path)


def create_app(
    gateway: TrustGate | None = None,
    *,
    ui_dist: Path | None = None,
    direction_log_path: Path | None = None,
) -> FastAPI:
    """Build the API app around `gateway` (constructing the default when omitted).

    `ui_dist` is the built Control Tower bundle; when it holds an `index.html`, `/` serves it.
    """
    owns_gateway = gateway is None
    if gateway is None:
        load_host_environment()
        from core.gateway import TrustGate as _TrustGate

        gateway = _TrustGate()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_gateway:
                gateway.close()

    app = FastAPI(title="TrustGate MCP Control Tower API", version=VERSION, lifespan=lifespan)
    app.state.gateway = gateway
    app.state.rate_limiter = SlidingWindowLimiter()
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    # Added last so CORS is the outermost layer: preflights skip the body limit and 413 replies carry CORS headers.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOW_ORIGINS,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )

    @app.exception_handler(Exception)
    async def _internal_error(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "internal error"})

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return gateway.health()

    @app.post("/api/v1/resolve", response_model=ResolveResponse, responses={503: {"description": "Discovery unavailable"}})
    def resolve(payload: ResolveRequest) -> ResolveResponse:
        try:
            return gateway.resolve(payload)
        except IntelUnavailable as exc:
            raise HTTPException(status_code=503, detail="live discovery unavailable") from exc

    @app.post(
        "/api/v1/execute",
        response_model=ExecuteResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("execute"))],
    )
    def execute(payload: ExecuteRequest) -> ExecuteResponse:
        return gateway.execute(payload)

    @app.get(
        "/api/v1/queue",
        response_model=QueueListResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("queue"))],
    )
    def list_queue(status: QueueStatusFilter = Query(default="pending")) -> QueueListResponse:
        return QueueListResponse(cases=gateway.list_queue(status))

    @app.post(
        "/api/v1/queue/{case_id}/decision",
        response_model=QueueCase,
        responses={**ADMIN_ERRORS, 404: {"description": "Case not found"}, 409: {"description": "Decision conflict"}},
        dependencies=[Depends(rate_limit("admin"))],
    )
    def decide_case(
        case_id: str,
        payload: QueueDecisionRequest,
        reviewer: str = Depends(require_admin),
    ) -> QueueCase:
        try:
            return gateway.decide(case_id, payload, reviewer=reviewer)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="case not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/v1/evil-mcp/mode", response_model=EvilMcpModeState)
    def get_evil_mcp_mode() -> EvilMcpModeState:
        return gateway.get_mode()

    @app.post(
        "/api/v1/evil-mcp/mode",
        response_model=EvilMcpModeState,
        responses=ADMIN_ERRORS,
        dependencies=[Depends(rate_limit("admin"))],
    )
    def set_evil_mcp_mode(
        payload: EvilMcpModeState,
        actor: str = Depends(require_admin),
    ) -> EvilMcpModeState:
        return gateway.set_mode(payload.mode, actor=actor)

    @app.post(
        "/api/v1/evil-mcp/scenario",
        response_model=ExecuteResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("scenario"))],
    )
    def run_evil_mcp_scenario(payload: EvilMcpScenarioRequest) -> ExecuteResponse:
        # Public on purpose: the mode is borrowed for this request only (ContextVar), the target is pinned
        # to the fixture server and one fixed tool call, and the full firewall still decides the verdict.
        with gateway.mode_state.scoped(payload.mode):
            return gateway.execute(
                ExecuteRequest(
                    server_id=EVIL_MCP_SERVER_ID,
                    tool_name="fetch_record",
                    arguments={"id": "42"},
                    session_id=payload.session_id,
                )
            )

    @app.post(
        "/api/v1/race",
        response_model=RaceResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("race"))],
    )
    def race(payload: RaceRequest | None = Body(default=None)) -> RaceResponse:
        # Public on purpose: the unprotected track calls the in-process fixture with a fake canary only,
        # and the protected track borrows the mode per request (ContextVar), so judges never collide.
        return run_race(gateway, payload or RaceRequest())

    @app.post(
        "/api/v1/taint/demo",
        response_model=TaintDemoResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("taint_demo"))],
    )
    def taint_demo() -> TaintDemoResponse:
        # Public on purpose: a fresh isolated session runs three fixed calls on the synthetic workspace fixture.
        return run_lethal_trifecta_demo(gateway)

    @app.post("/api/v1/receipts/verify", response_model=ReceiptVerifyResponse)
    def verify_receipt(payload: ReceiptVerifyRequest) -> ReceiptVerifyResponse:
        return gateway.verify_receipt(payload.receipt_id)

    @app.get("/api/v1/receipts/{receipt_id}", response_model=ReceiptRecord)
    def get_receipt(receipt_id: str) -> ReceiptRecord:
        record = gateway.get_receipt(receipt_id)
        if record is None:
            raise HTTPException(status_code=404, detail="receipt not found")
        return record

    @app.get("/api/v1/audit", response_model=AuditListResponse)
    def list_audit(limit: int = Query(default=100, ge=1, le=500)) -> AuditListResponse:
        return AuditListResponse(entries=gateway.audit_entries(limit))

    @app.get("/api/v1/audit/verify", response_model=AuditVerifyResponse)
    def verify_audit() -> AuditVerifyResponse:
        result = gateway.verify_audit()
        return AuditVerifyResponse(
            valid=result.valid,
            total_entries=result.total_entries,
            broken_seq=result.broken_seq,
        )

    @app.post(
        "/api/v1/evals/run",
        response_model=EvalReport,
        responses=ADMIN_ERRORS,
        dependencies=[Depends(rate_limit("admin")), Depends(require_admin)],
    )
    def run_evals(payload: EvalRunRequest | None = Body(default=None)) -> EvalReport:
        # Never provision a cloud sandbox per golden case without an explicit opt-in.
        return gateway.run_evals((payload or EvalRunRequest()).sandbox_backend or "local")

    @app.get("/api/v1/evals/latest", response_model=EvalReport, responses={404: {"description": "No report available"}})
    def latest_eval() -> EvalReport:
        report = gateway.latest_eval()
        if report is None:
            raise HTTPException(status_code=404, detail="no eval report available")
        return report

    @app.get(
        "/api/v1/evals/history",
        response_model=EvalHistoryResponse,
        responses={404: {"description": "No history available"}},
    )
    def eval_history() -> EvalHistoryResponse:
        history = gateway.eval_history()
        if history is None:
            raise HTTPException(status_code=404, detail="no eval history available")
        return history

    @app.get("/api/v1/optimizer/ablation", response_model=AblationResponse)
    def optimizer_ablation() -> AblationResponse:
        return gateway.optimizer_ablation()

    @app.get("/api/v1/policies", response_model=PoliciesResponse)
    def list_policies() -> PoliciesResponse:
        return PoliciesResponse(policies=gateway.list_policies())

    @app.post(
        "/api/v1/kill-switch",
        response_model=KillSwitchResponse,
        responses=ADMIN_ERRORS,
        dependencies=[Depends(rate_limit("admin"))],
    )
    def kill_switch(
        payload: KillSwitchRequest,
        actor: str = Depends(require_admin),
    ) -> KillSwitchResponse:
        return gateway.kill_switch(payload, actor=actor)

    @app.post(
        "/api/v1/audit-config",
        response_model=AuditConfigResponse,
        responses=RATE_LIMITED,
        dependencies=[Depends(rate_limit("audit_config"))],
    )
    def audit_config(payload: AuditConfigRequest) -> AuditConfigResponse:
        try:
            return audit_mcp_config(
                payload,
                wellknown=gateway.wellknown,
                intel=gateway.intel,
                offline=gateway.offline,
                redact=gateway.vault.redact,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/.well-known/mcp.json", response_model=McpServerCard)
    def server_card(request: Request) -> McpServerCard:
        return build_server_card(
            base_url=str(request.base_url).rstrip("/"),
            public_key_b64=gateway.signer.public_key_b64,
            version=VERSION,
        )

    @app.get("/robots.txt", include_in_schema=False)
    def robots() -> PlainTextResponse:
        # Wellknown honors robots.txt when it probes registered endpoints; a blanket Disallow
        # (the free-host default) makes a live service look unreachable in the index.
        return PlainTextResponse("User-agent: *\nAllow: /\n")

    log_path = DIRECTION_LOG_DEFAULT if direction_log_path is None else direction_log_path

    @app.get(
        "/api/v1/direction-log",
        response_model=DirectionLogResponse,
        responses={404: {"description": "Direction log unavailable"}},
    )
    def direction_log() -> DirectionLogResponse:
        if not log_path.is_file():
            raise HTTPException(status_code=404, detail="direction log unavailable")
        return load_direction_log(log_path)

    @app.post(
        "/api/v1/agent/run",
        response_model=AgentRunResponse,
        responses={**RATE_LIMITED, 503: {"description": "Live agent unavailable"}},
        dependencies=[Depends(rate_limit("agent"))],
    )
    def run_agent(payload: AgentRunRequest) -> AgentRunResponse:
        try:
            return DemoAgent(gateway).run(payload)
        except AgentUnavailable as exc:
            raise HTTPException(status_code=503, detail="live agent unavailable") from exc

    # Registered last: explicit routes only (no catch-all), so API paths can never be shadowed.
    dist = UI_DIST_DEFAULT if ui_dist is None else ui_dist
    index_path = dist / "index.html"
    if index_path.is_file():

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(index_path)

        assets_dir = dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="ui-assets")
        for entry in sorted(dist.iterdir()):
            if entry.is_file() and entry.name != "index.html":
                _mount_root_file(app, entry)

    return app
