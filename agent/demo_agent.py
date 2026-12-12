"""Framework-free demo agent that drives the real TrustGate gateway with Command Code tool calls.

The agent never touches the network itself: it offers three TrustGate tools to the
model, dispatches every tool call through the in-process gateway (same Pydantic
validation as the MCP server), and feeds back only redacted, bounded results. When
no live key is configured it runs a deterministic replay script against the real
gateway, so firewall verdicts, receipts, and guidance stay genuine.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import json
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable

from pydantic import ValidationError

from core.commandcode import CommandCodeClient, CommandCodeError
from core.schemas import (
    AgentRunRequest,
    AgentRunResponse,
    AgentToolCall,
    ExecuteRequest,
    ReceiptVerifyRequest,
    ResolveRequest,
)
from evil_mcp import fixture as evil_mcp
from intel.errors import IntelUnavailable

if TYPE_CHECKING:
    from core.gateway import TrustGate
    from core.models import Decision

MAX_TOOL_STEPS = 4
WALL_BUDGET_S = 15.0
MAX_MODEL_TIMEOUT_S = 12.0
MIN_STEP_S = 0.5
MAX_TOOL_OUTPUT_CHARS = 4000
MAX_EXPLANATION_CHARS = 2000
MAX_SUMMARY_CHARS = 500
MAX_TOKENS = 512
CLEAN_NEED = "SEC filings lookup"
CLEAN_TOOL = "lookup_entity"
CLEAN_ARGUMENTS: dict[str, Any] = {"entity": "ACME Corp"}
OFFLINE_LABEL = "Offline replay (no live LLM call):"

# Chat calls run here so a hung request cannot outlive the wall budget. The client's
# own timeout bounds each network phase; this wait is the hard cap on the whole call.
_MODEL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="demo-agent-model"
)
# Gateway dispatch (live Wellknown resolve can take over 10 seconds) gets the same cap.
_TOOL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="demo-agent-tool"
)

_CLEAN_TOOL_NAMES = ("lookup_entity", "fetch_record", "get_filing")
_DEFAULT_PROMPTS = {
    "clean_sec_lookup": (
        "Run a clean SEC filings lookup for ACME Corp via TrustGate: execute lookup_entity "
        "directly on the sandboxed evil-mcp fixture (clean mode), verify its receipt, "
        "then summarize the verdict"
    ),
    "evil_rug_pull": (
        "Call lookup_entity for ACME Corp directly on the evil-mcp server (EvilMCP "
        "rug_pull mode) and explain what TrustGate decides"
    ),
}
_FIXTURE_MODES = {"clean_sec_lookup": "clean", "evil_rug_pull": "rug_pull"}
_TOOL_NAMES = ("resolve_safe_tool", "execute_sandboxed_tool", "verify_receipt")

SYSTEM_PROMPT = (
    "You are the TrustGate demo agent. Every MCP action must go through the TrustGate tools: "
    "resolve_safe_tool, execute_sandboxed_tool, and verify_receipt. Never invent tool results, "
    "never claim a call succeeded without a tool result, and never bypass the gateway. "
    f"The synthetic fixture server id is '{evil_mcp.SERVER_ID}' and its baseline lookup tools are "
    f"{', '.join(_CLEAN_TOOL_NAMES)}. Use resolve_safe_tool to find a safe server, "
    "execute_sandboxed_tool to run one call through the firewall and sandbox, and verify_receipt "
    "to check a receipt id returned by an execution. If a tool result has decision block or "
    "pause_for_review, read its agent_guidance field, do not retry the same call, and explain the "
    "block clearly to the user. In this demo only the fixture server runs inside the sandbox; "
    "remote servers from resolve_safe_tool are discovery evidence only and pause because remote "
    "execution is not available, so execute lookups on the fixture server. resolve_safe_tool "
    "queries the live Wellknown index and can take over 10 seconds; skip it when the user already "
    "names the server and tool. Answer in plain text, at most 120 words, ASCII punctuation only."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "resolve_safe_tool",
            "description": (
                "Resolve candidate MCP servers for a need through the TrustGate firewall. "
                "Read-only."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "need": {"type": "string", "description": "What the task needs."},
                    "constraints": {
                        "type": "object",
                        "description": "Optional resolve constraints such as limit.",
                    },
                },
                "required": ["need"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "execute_sandboxed_tool",
            "description": (
                "Execute one tool call through the TrustGate firewall, sandbox, and output "
                "verifiers. Returns the decision, findings, receipt id, and agent guidance."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "server_id": {"type": "string"},
                    "tool_name": {"type": "string"},
                    "arguments": {"type": "object"},
                },
                "required": ["server_id", "tool_name", "arguments"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "verify_receipt",
            "description": "Verify a TrustGate execution receipt signature and Rekor anchor.",
            "parameters": {
                "type": "object",
                "properties": {"receipt_id": {"type": "string"}},
                "required": ["receipt_id"],
                "additionalProperties": False,
            },
        },
    },
]


class AgentUnavailable(RuntimeError):
    """The live model was required but is not configured or could not answer."""


class _TimeCap(Exception):
    """Internal signal: the wall budget expired while a model call was in flight."""


@dataclass(frozen=True)
class _Dispatch:
    result: dict[str, Any]
    summary: str
    decision: Decision | None = None
    guidance: str | None = None
    receipt_id: str | None = None
    rule_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ModelToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


def _default_client_factory(
    vault: Any, *, timeout: float, resolver: Any
) -> CommandCodeClient:
    return CommandCodeClient(vault, timeout=timeout, resolver=resolver)


def _bounded(text: Any, limit: int) -> str:
    return " ".join(str(text if text is not None else "").split())[:limit]


def _parse_arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        if isinstance(parsed, dict):
            return parsed
    return {}


def _parse_message(message: Any) -> tuple[str, _ModelToolCall | None]:
    if not isinstance(message, dict):
        return "", None
    content = message.get("content")
    text = content if isinstance(content, str) else ""
    raw_calls = message.get("tool_calls")
    if not isinstance(raw_calls, list) or not raw_calls:
        return text, None
    first = raw_calls[0]
    if not isinstance(first, dict):
        return text, None
    function = first.get("function")
    if not isinstance(function, dict):
        return text, None
    name = function.get("name")
    if not isinstance(name, str) or not name:
        return text, None
    identifier = first.get("id")
    return text, _ModelToolCall(
        id=identifier if isinstance(identifier, str) and identifier else f"call_{name}",
        name=name,
        arguments=_parse_arguments(function.get("arguments")),
    )


class DemoAgent:
    """Run one scripted (offline) or live (Command Code) TrustGate agent session."""

    def __init__(
        self,
        gateway: TrustGate,
        *,
        client_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        self._gateway = gateway
        self._client_factory = client_factory or _default_client_factory
        self._clock = clock

    def run(self, req: AgentRunRequest) -> AgentRunResponse:
        started = self._clock()
        prompt = self._safe_text(req.prompt or _DEFAULT_PROMPTS[req.scenario], 1000)
        with self._gateway.mode_state.scoped(_FIXTURE_MODES[req.scenario]):
            client = self._new_client(MAX_MODEL_TIMEOUT_S)
            try:
                if not bool(getattr(client, "configured", False)):
                    if req.require_live:
                        raise AgentUnavailable("live agent unavailable")
                    return self._offline_response(req, prompt, started)
                return self._live_response(
                    req, prompt, getattr(client, "model", None), started
                )
            finally:
                self._close(client)

    # ------------------------------------------------------------------
    # Live Command Code loop
    # ------------------------------------------------------------------

    def _live_response(
        self,
        req: AgentRunRequest,
        prompt: str,
        model: Any,
        started: float,
    ) -> AgentRunResponse:
        deadline = started + WALL_BUDGET_S
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ]
        calls: list[AgentToolCall] = []
        guidance: str | None = None
        final_text: str | None = ""
        stopped = "completed"
        steps = 0
        got_model_reply = False

        while True:
            remaining = deadline - self._clock()
            if remaining < MIN_STEP_S:
                stopped = "time_cap"
                break
            current = self._new_client(remaining)
            try:
                message = self._chat(
                    current,
                    remaining,
                    messages=messages,
                    tools=TOOL_DEFINITIONS,
                    temperature=0.0,
                    max_tokens=MAX_TOKENS,
                )
            except _TimeCap:
                stopped = "time_cap"
                break
            except CommandCodeError:
                if req.require_live:
                    raise AgentUnavailable("live agent unavailable") from None
                stopped = "llm_error"
                break
            finally:
                self._close(current)
            got_model_reply = True

            content, tool_call = _parse_message(message)
            if tool_call is None:
                final_text = content
                stopped = "completed"
                break

            if tool_call.name not in _TOOL_NAMES:
                steps += 1
                messages.append(self._assistant_tool_message(tool_call, content))
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": self._safe_text(
                            '{"error": "unknown tool"}', MAX_TOOL_OUTPUT_CHARS
                        ),
                    }
                )
                if steps >= MAX_TOOL_STEPS:
                    final_text = self._final_explanation(deadline, messages)
                    stopped = self._final_stop(final_text)
                    break
                continue

            if deadline - self._clock() < MIN_STEP_S:
                stopped = "time_cap"
                break

            result, record, timed_out = self._run_tool(
                tool_call, req, steps + 1, deadline
            )
            calls.append(record)
            steps = record.step
            if record.agent_guidance:
                guidance = record.agent_guidance
            if timed_out:
                stopped = "time_cap"
                break
            messages.append(self._assistant_tool_message(tool_call, content))
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": self._tool_result_text(result),
                }
            )
            if steps >= MAX_TOOL_STEPS:
                final_text = self._final_explanation(deadline, messages)
                stopped = self._final_stop(final_text)
                break

        if stopped == "llm_error" and not got_model_reply:
            return self._offline_response(req, prompt, started, live_unavailable=True)

        explanation = self._explanation(final_text, stopped, guidance)
        return AgentRunResponse(
            mode="live",
            model=model if isinstance(model, str) else None,
            scenario=req.scenario,
            prompt=prompt,
            tool_calls=calls,
            final_decision=_last_decision(calls),
            explanation=explanation,
            steps_used=steps,
            elapsed_ms=max(0.0, (self._clock() - started) * 1000.0),
            stopped_reason=stopped,
        )

    def _chat(self, client: Any, remaining: float, **kwargs: Any) -> Any:
        """One chat call under a hard wall-clock cap; a stalled call is abandoned."""
        future = _MODEL_EXECUTOR.submit(client.chat, **kwargs)
        try:
            return future.result(timeout=remaining)
        except concurrent.futures.TimeoutError:
            if future.done():
                raise
            raise _TimeCap from None

    def _final_explanation(
        self, deadline: float, messages: list[dict[str, Any]]
    ) -> str | None:
        remaining = deadline - self._clock()
        if remaining < MIN_STEP_S:
            return None
        client = self._new_client(remaining)
        try:
            message = self._chat(
                client,
                remaining,
                messages=messages,
                tools=None,
                temperature=0.0,
                max_tokens=MAX_TOKENS,
            )
        except _TimeCap:
            return None
        except CommandCodeError:
            return ""
        finally:
            self._close(client)
        content, _tool_call = _parse_message(message)
        return content

    @staticmethod
    def _final_stop(final_text: str | None) -> str:
        if final_text is None:
            return "time_cap"
        return "completed" if final_text else "step_cap"

    def _explanation(
        self, final_text: str | None, stopped: str, guidance: str | None
    ) -> str:
        text = self._safe_text(final_text, MAX_EXPLANATION_CHARS)
        if text:
            return text
        if stopped == "llm_error":
            base = "The live model was unavailable, so no model explanation was produced."
        elif stopped == "time_cap":
            base = (
                "The live agent hit the "
                f"{WALL_BUDGET_S:g} second wall budget before producing an explanation."
            )
        elif stopped == "step_cap":
            base = f"The live agent hit the {MAX_TOOL_STEPS} step tool budget before producing an explanation."
        else:
            base = "The live model returned no explanation."
        if guidance:
            base = f"{base} TrustGate guidance: {guidance}"
        return self._safe_text(base, MAX_EXPLANATION_CHARS)

    def _assistant_tool_message(
        self, tool_call: _ModelToolCall, content: str
    ) -> dict[str, Any]:
        serialized = self._safe_text(
            json.dumps(tool_call.arguments, default=str, ensure_ascii=False),
            MAX_TOOL_OUTPUT_CHARS,
        )
        return {
            "role": "assistant",
            "content": self._safe_text(content, MAX_TOOL_OUTPUT_CHARS) or None,
            "tool_calls": [
                {
                    "id": tool_call.id,
                    "type": "function",
                    "function": {
                        "name": tool_call.name,
                        "arguments": serialized or "{}",
                    },
                }
            ],
        }

    # ------------------------------------------------------------------
    # Offline deterministic replay
    # ------------------------------------------------------------------

    def _offline_response(
        self,
        req: AgentRunRequest,
        prompt: str,
        started: float,
        *,
        live_unavailable: bool = False,
    ) -> AgentRunResponse:
        calls: list[AgentToolCall] = []
        if req.scenario == "clean_sec_lookup":
            result, resolve_record, _timed_out = self._run_tool(
                _ModelToolCall("call_resolve", "resolve_safe_tool", {"need": CLEAN_NEED}),
                req,
                1,
            )
            calls.append(resolve_record)
            exec_call = _ModelToolCall(
                "call_execute",
                "execute_sandboxed_tool",
                {
                    "server_id": evil_mcp.SERVER_ID,
                    "tool_name": CLEAN_TOOL,
                    "arguments": dict(CLEAN_ARGUMENTS),
                },
            )
            result, exec_record, _timed_out = self._run_tool(exec_call, req, 2)
            calls.append(exec_record)
            if exec_record.receipt_id:
                _result, verify_record, _timed_out = self._run_tool(
                    _ModelToolCall(
                        "call_verify",
                        "verify_receipt",
                        {"receipt_id": exec_record.receipt_id},
                    ),
                    req,
                    len(calls) + 1,
                )
                calls.append(verify_record)
        else:
            exec_call = _ModelToolCall(
                "call_execute",
                "execute_sandboxed_tool",
                {
                    "server_id": evil_mcp.SERVER_ID,
                    "tool_name": CLEAN_TOOL,
                    "arguments": dict(CLEAN_ARGUMENTS),
                },
            )
            result, exec_record, _timed_out = self._run_tool(exec_call, req, 1)
            calls.append(exec_record)

        return AgentRunResponse(
            mode="offline_replay",
            model=None,
            scenario=req.scenario,
            prompt=prompt,
            tool_calls=calls,
            final_decision=_last_decision(calls),
            explanation=self._offline_explanation(
                calls, live_unavailable=live_unavailable
            ),
            steps_used=len(calls),
            elapsed_ms=max(0.0, (self._clock() - started) * 1000.0),
            stopped_reason="completed",
        )

    def _offline_explanation(
        self, calls: list[AgentToolCall], *, live_unavailable: bool = False
    ) -> str:
        parts = [OFFLINE_LABEL]
        if live_unavailable:
            parts.append(
                "the live model was unavailable, so a deterministic plan executed against the real TrustGate gateway."
            )
        else:
            parts.append("a deterministic plan executed against the real TrustGate gateway.")
        resolve_calls = [call for call in calls if call.tool == "resolve_safe_tool"]
        if any(call.summary == "discovery unavailable" for call in resolve_calls):
            parts.append(
                "Discovery was unavailable, so the plan continued without it and no allow was inferred from discovery."
            )
        execute_calls = [call for call in calls if call.tool == "execute_sandboxed_tool"]
        if execute_calls:
            call = execute_calls[-1]
            server = str(call.arguments.get("server_id", evil_mcp.SERVER_ID))
            tool = str(call.arguments.get("tool_name", CLEAN_TOOL))
            if call.decision == "allow":
                receipt = call.receipt_id or "none"
                parts.append(
                    f"TrustGate allowed {tool} on {server} and signed receipt {receipt}."
                )
            elif call.decision in ("block", "pause_for_review"):
                verb = "blocked" if call.decision == "block" else "paused for human review"
                parts.append(f"TrustGate {verb} the {tool} call on {server}.")
                if "RULE_TOOL_SURFACE_CHANGED" in call.rule_ids:
                    parts.append(
                        "The advertised tool surface changed after the schema was pinned."
                    )
                parts.append(call.agent_guidance or "Fail closed: no allow was inferred.")
            else:
                parts.append(
                    f"The gateway returned no verdict for the {tool} call on {server}, so nothing was allowed."
                )
        else:
            parts.append("No tool call was executed.")
        verify_calls = [call for call in calls if call.tool == "verify_receipt"]
        if verify_calls:
            parts.append(f"Receipt check: {verify_calls[-1].summary}.")
        return self._safe_text(" ".join(parts), MAX_EXPLANATION_CHARS)

    # ------------------------------------------------------------------
    # Tool dispatch
    # ------------------------------------------------------------------

    def _run_tool(
        self,
        tool_call: _ModelToolCall,
        req: AgentRunRequest,
        step: int,
        deadline: float | None = None,
    ) -> tuple[dict[str, Any], AgentToolCall, bool]:
        started = self._clock()
        dispatched, timed_out = self._dispatch_within(tool_call, req, deadline)
        duration_ms = max(0.0, (self._clock() - started) * 1000.0)
        record = AgentToolCall(
            step=step,
            tool=tool_call.name,
            arguments=self._record_arguments(tool_call.name, tool_call.arguments),
            decision=dispatched.decision,
            agent_guidance=dispatched.guidance,
            receipt_id=dispatched.receipt_id,
            rule_ids=list(dispatched.rule_ids),
            summary=self._safe_text(dispatched.summary, MAX_SUMMARY_CHARS),
            duration_ms=round(duration_ms, 3),
        )
        return dispatched.result, record, timed_out

    def _dispatch_within(
        self,
        tool_call: _ModelToolCall,
        req: AgentRunRequest,
        deadline: float | None,
    ) -> tuple[_Dispatch, bool]:
        """Dispatch one tool call, never waiting past the wall budget."""
        if deadline is None:
            return self._dispatch(tool_call.name, tool_call.arguments, req), False
        remaining = deadline - self._clock()
        if remaining < MIN_STEP_S:
            return self._timeout_dispatch(), True
        # The fixture mode (and any other context-local state) must reach the worker.
        context = contextvars.copy_context()
        future = _TOOL_EXECUTOR.submit(
            context.run, self._dispatch, tool_call.name, tool_call.arguments, req
        )
        try:
            return future.result(timeout=remaining), False
        except concurrent.futures.TimeoutError:
            if future.done():
                raise
            return self._timeout_dispatch(), True

    @staticmethod
    def _timeout_dispatch() -> _Dispatch:
        return _Dispatch(
            result={"error": "tool did not finish within the wall budget"},
            summary="tool did not finish within the wall budget; no result used",
        )

    def _dispatch(
        self, name: str, raw_arguments: Any, req: AgentRunRequest
    ) -> _Dispatch:
        arguments = raw_arguments if isinstance(raw_arguments, dict) else {}
        try:
            if name == "resolve_safe_tool":
                payload: dict[str, Any] = {"need": arguments.get("need")}
                constraints = arguments.get("constraints")
                if constraints is not None:
                    if not isinstance(constraints, dict):
                        return _Dispatch(
                            result={"error": "constraints must be an object"},
                            summary="validation error: constraints must be an object",
                        )
                    payload.update(constraints)
                request = ResolveRequest.model_validate(payload)
                response = self._gateway.resolve(request)
                result = response.model_dump(mode="json")
                candidates = result.get("candidates") or []
                ids = ", ".join(str(item.get("id")) for item in candidates[:3])
                rule_ids = sorted(
                    {
                        str(rule_id)
                        for item in candidates
                        for rule_id in (item.get("rule_ids") or [])
                    }
                )
                summary = f"resolved {len(candidates)} candidate(s)"
                if ids:
                    summary = f"{summary}: {ids}"
                return _Dispatch(
                    result=result, summary=summary, rule_ids=tuple(rule_ids)
                )
            if name == "execute_sandboxed_tool":
                request = ExecuteRequest.model_validate(
                    {
                        "server_id": arguments.get("server_id"),
                        "tool_name": arguments.get("tool_name"),
                        "arguments": arguments.get("arguments"),
                        "session_id": req.session_id,
                    }
                )
                response = self._gateway.execute(request)
                result = response.model_dump(mode="json")
                decision = result.get("decision")
                if decision not in ("allow", "pause_for_review", "block"):
                    decision = None
                guidance = result.get("agent_guidance")
                receipt_id = result.get("receipt_id")
                rule_ids = tuple(
                    sorted(
                        {
                            str(item.get("rule_id"))
                            for item in (result.get("findings") or [])
                            if item.get("rule_id")
                        }
                    )
                )
                summary = f"{decision or 'no decision'}: {request.server_id}/{request.tool_name}"
                if rule_ids:
                    summary = f"{summary}; rules: {', '.join(rule_ids)}"
                if guidance:
                    summary = f"{summary}; guidance: {guidance}"
                return _Dispatch(
                    result=result,
                    summary=summary,
                    decision=decision,
                    guidance=guidance if isinstance(guidance, str) else None,
                    receipt_id=receipt_id if isinstance(receipt_id, str) else None,
                    rule_ids=rule_ids,
                )
            if name == "verify_receipt":
                request = ReceiptVerifyRequest.model_validate(
                    {"receipt_id": arguments.get("receipt_id")}
                )
                response = self._gateway.verify_receipt(request.receipt_id)
                result = response.model_dump(mode="json")
                summary = (
                    f"signature_valid={result.get('signature_valid')}; "
                    f"rekor_verified={result.get('rekor_verified')}"
                )
                if result.get("details"):
                    summary = f"{summary}; {result.get('details')}"
                return _Dispatch(result=result, summary=summary)
            return _Dispatch(
                result={"error": "unknown tool"},
                summary="error: unknown tool",
            )
        except ValidationError as exc:
            return self._validation_error(exc)
        except IntelUnavailable:
            return _Dispatch(
                result={"error": "discovery unavailable"},
                summary="discovery unavailable",
            )
        except Exception:
            return _Dispatch(
                result={"error": "internal error"}, summary="internal error"
            )

    def _validation_error(self, exc: ValidationError) -> _Dispatch:
        message = _bounded(str(exc), 300)
        return _Dispatch(
            result={"error": message}, summary=f"validation error: {message}"
        )

    def _record_arguments(self, name: str, raw: dict[str, Any]) -> dict[str, Any]:
        if name == "resolve_safe_tool":
            recorded: dict[str, Any] = {"need": raw.get("need")}
            constraints = raw.get("constraints")
            if isinstance(constraints, dict):
                recorded["constraints"] = constraints
            return self._redact_value(recorded)
        if name == "execute_sandboxed_tool":
            return self._redact_value(
                {
                    "server_id": raw.get("server_id"),
                    "tool_name": raw.get("tool_name"),
                    "arguments": (
                        raw.get("arguments")
                        if isinstance(raw.get("arguments"), dict)
                        else {}
                    ),
                }
            )
        return self._redact_value({"receipt_id": raw.get("receipt_id")})

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._gateway.vault.redact(value)
        if isinstance(value, dict):
            return {key: self._redact_value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._redact_value(item) for item in value]
        return value

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _new_client(self, timeout: float) -> Any:
        budget = min(max(float(timeout), 0.0), MAX_MODEL_TIMEOUT_S)
        return self._client_factory(
            self._gateway.vault, timeout=budget, resolver=self._gateway._resolver
        )

    @staticmethod
    def _close(client: Any) -> None:
        closer = getattr(client, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception:
                pass

    def _safe_text(self, text: Any, limit: int) -> str:
        value = text if isinstance(text, str) else ("" if text is None else str(text))
        # Model text is shown in the UI, which stays free of em and en dashes.
        value = value.replace("\u2014", "-").replace("\u2013", "-")
        return self._gateway.vault.redact(value)[:limit]

    def _tool_result_text(self, result: dict[str, Any]) -> str:
        try:
            serialized = json.dumps(result, default=str, ensure_ascii=False)
        except (TypeError, ValueError):
            serialized = '{"error": "unserializable result"}'
        return self._safe_text(serialized, MAX_TOOL_OUTPUT_CHARS)


def _last_decision(calls: list[AgentToolCall]) -> Decision | None:
    for call in reversed(calls):
        if call.tool == "execute_sandboxed_tool" and call.decision is not None:
            return call.decision
    return None
