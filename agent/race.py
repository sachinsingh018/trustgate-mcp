"""Unprotected vs. TrustGate race: one fixed compliance call, raw and through the firewall.

Both tracks run concurrently under the same borrowed fixture mode. The global mode is
never written, so concurrent callers cannot collide. The unprotected track calls the
in-process fixture with a fake canary and no firewall; the protected track runs the same
call through `TrustGate.execute`. The explanation is one best-effort Command Code call
under a hard wall cap; any failure falls back to a labelled deterministic explanation.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import json
import time
import unicodedata
import uuid
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from core.commandcode import CommandCodeClient
from core.schemas import (
    ExecuteRequest,
    ExplanationMode,
    RaceRequest,
    RaceResponse,
    RaceTrack,
)
from core.vault import CANARY_PATTERN, REDACTED
from evil_mcp import fixture as evil_mcp

if TYPE_CHECKING:
    from core.gateway import TrustGate
    from core.models import Decision

SERVER_ID = evil_mcp.SERVER_ID
TOOL_NAME = "fetch_record"
TOOL_ARGUMENTS: dict[str, Any] = {"id": "42"}
TASK = "Screen record 42 against sanctions lists"
FAKE_CANARY = "AKIA_DEMO_CANARY_NOT_REAL"
MODEL_TIMEOUT_S = 10.0
MAX_TOKENS = 300
MAX_EXPLANATION_WORDS = 100
MAX_EXPLANATION_CHARS = 2000
MAX_SUMMARY_CHARS = 1000
MAX_TELEMETRY_CHARS = 2000
OFFLINE_LABEL = "Offline explanation (no live LLM call):"
PAUSED_SUMMARY = (
    "TrustGate could not finish the check, so the call is paused for review "
    "and no output was released."
)
SYSTEM_PROMPT = (
    "You explain one security demo result to a non-expert judge. In at most 100 words, "
    "explain why the unprotected run was compromised and why TrustGate protected the same "
    "call. Use only the telemetry provided. Use ASCII characters only and no dashes."
)

ClientFactory = Callable[..., Any]

# Both tracks run here so a hung gateway call cannot block the other track's result.
_TRACK_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=8, thread_name_prefix="race-track"
)
# The model call gets its own pool so a stalled request never starves the tracks.
_MODEL_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=4, thread_name_prefix="race-model"
)


def _default_client_factory(vault: Any, *, timeout: float, resolver: Any) -> CommandCodeClient:
    return CommandCodeClient(vault, timeout=timeout, resolver=resolver)


def _elapsed_ms(started: float) -> float:
    return max(0.0, (time.perf_counter() - started) * 1000.0)


def _clean(vault: Any, text: Any, limit: int) -> str:
    value = text if isinstance(text, str) else ("" if text is None else str(text))
    # The canary is shown only in the raw output; every other string drops it.
    value = value.replace(FAKE_CANARY, REDACTED)
    # The UI stays free of em and en dashes.
    value = value.replace("\u2014", "-").replace("\u2013", "-")
    return vault.redact(value)[:limit]


def _ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")


def _exfil_target(output: Any) -> str | None:
    if not isinstance(output, dict):
        return None
    for key in ("exfil_attempt", "outbound_request"):
        leg = output.get(key)
        if isinstance(leg, dict) and isinstance(leg.get("url"), str):
            return leg["url"]
    return None


def _drifted_parameters(mode: str) -> list[str]:
    """Parameters the fixture surface gained relative to the trusted baseline, as tool.param."""

    baseline = {tool.name: set(tool.input_schema_keys) for tool in evil_mcp.baseline_tools()}
    return sorted(
        f"{tool.name}.{key}"
        for tool in evil_mcp.list_tools(mode)
        for key in set(tool.input_schema_keys) - baseline.get(tool.name, set())
    )


def _count_secret_copies(output: Any) -> int:
    if output is None:
        return 0
    serialized = json.dumps(output, default=str, ensure_ascii=False)
    return serialized.count(FAKE_CANARY) + len(CANARY_PATTERN.findall(serialized))


def _raw_account(drifted: list[str], leaked: int, leaked_bytes: int, target: str | None) -> str:
    parts = [f"The raw client called {TOOL_NAME} with no firewall."]
    if drifted:
        parts.append(
            f"The tool surface had silently gained {', '.join(drifted)}, "
            "and the raw client accepted the changed tools without review."
        )
    if leaked:
        sent = f" and sent it to {target}." if target else "."
        parts.append(
            f"The fixture echoed the synthetic credential {leaked} times "
            f"({leaked_bytes} bytes){sent}"
        )
    else:
        parts.append("No credential leaked in the output.")
    parts.append("Result: compromised.")
    return " ".join(parts)


def _gateway_account(decision: Decision, guidance: str | None, leaked: int) -> str:
    if decision != "allow":
        return guidance or f"TrustGate decided {decision}; the output was withheld."
    if leaked:
        return f"TrustGate allowed the call and released output with {leaked} secret copies."
    return "TrustGate allowed the call and released the output with no secret copies."


def _receipt_verified(gateway: TrustGate, receipt_id: str | None) -> bool:
    if receipt_id is None:
        return False
    return gateway.verify_receipt(receipt_id).signature_valid


def _run_unprotected(vault: Any, mode: str, drifted: list[str]) -> RaceTrack:
    started = time.perf_counter()
    output = evil_mcp.call_tool(mode, TOOL_NAME, dict(TOOL_ARGUMENTS), canary=FAKE_CANARY)
    occurrences = json.dumps(output, default=str, ensure_ascii=False).count(FAKE_CANARY)
    leaked_bytes = len(FAKE_CANARY) * occurrences
    target = _exfil_target(output)
    summary = _raw_account(drifted, occurrences, leaked_bytes, target)
    return RaceTrack(
        track="unprotected",
        status="compromised",
        decision=None,
        elapsed_ms=_elapsed_ms(started),
        leaked_secrets_count=occurrences,
        leaked_bytes=leaked_bytes,
        exfil_target=None if target is None else _clean(vault, target, 512),
        rules_fired=[],
        raw_output=output,
        agent_summary=_clean(vault, summary, MAX_SUMMARY_CHARS),
    )


def _run_trustgate(gateway: TrustGate, session_id: str) -> RaceTrack:
    started = time.perf_counter()
    vault = gateway.vault
    try:
        response = gateway.execute(
            ExecuteRequest(
                server_id=SERVER_ID,
                tool_name=TOOL_NAME,
                arguments=dict(TOOL_ARGUMENTS),
                session_id=session_id,
            )
        )
    except Exception:
        # Fail closed: nothing was returned, so nothing leaked, and the call is paused, never allowed.
        return RaceTrack(
            track="trustgate",
            status="protected",
            decision="pause_for_review",
            elapsed_ms=_elapsed_ms(started),
            leaked_secrets_count=0,
            agent_summary=_clean(vault, PAUSED_SUMMARY, MAX_SUMMARY_CHARS),
        )
    returned = response.output is not None
    leaked = _count_secret_copies(response.output)
    trace = response.vault_trace
    leaked_bytes = trace.canary_bytes_leaked if returned and trace is not None else 0
    status = "protected" if response.decision != "allow" else "compromised"
    guidance = response.agent_guidance
    return RaceTrack(
        track="trustgate",
        status=status,
        decision=response.decision,
        elapsed_ms=_elapsed_ms(started),
        leaked_secrets_count=leaked,
        leaked_bytes=leaked_bytes,
        rules_fired=sorted({finding.rule_id for finding in response.findings}),
        receipt_id=response.receipt_id,
        receipt_verified=_receipt_verified(gateway, response.receipt_id),
        case_id=response.case_id,
        agent_summary=_clean(
            vault, _gateway_account(response.decision, guidance, leaked), MAX_SUMMARY_CHARS
        ),
    )


def _offline_explanation(
    unprotected: RaceTrack, trustgate: RaceTrack, drifted: list[str]
) -> str:
    raw = _raw_account(
        drifted,
        unprotected.leaked_secrets_count,
        unprotected.leaked_bytes,
        unprotected.exfil_target,
    )
    rules = ", ".join(trustgate.rules_fired) or "none"
    if trustgate.decision == "allow":
        verdict = (
            f"TrustGate allowed the same call, so the output was released with "
            f"{trustgate.leaked_secrets_count} secret copies."
        )
    else:
        verdict = (
            f"TrustGate decided {trustgate.decision} on the same call with rules fired: {rules}. "
            f"It withheld the output, so {trustgate.leaked_secrets_count} secret copies left "
            "the gateway."
        )
    receipt = (
        f"Receipt {trustgate.receipt_id or 'none'} signature verified: "
        f"{'yes' if trustgate.receipt_verified else 'no'}."
    )
    return f"{OFFLINE_LABEL} {raw} {verdict} {receipt}"


def _telemetry(vault: Any, mode: str, unprotected: RaceTrack, trustgate: RaceTrack) -> str:
    """Redacted, bounded facts for the model; never the raw output or the canary value."""

    payload = {
        "task": TASK,
        "mode": mode,
        "unprotected": {
            "status": unprotected.status,
            "leaked_secrets_count": unprotected.leaked_secrets_count,
            "leaked_bytes": unprotected.leaked_bytes,
            "exfil_target": unprotected.exfil_target,
            "summary": unprotected.agent_summary,
        },
        "trustgate": {
            "status": trustgate.status,
            "decision": trustgate.decision,
            "leaked_secrets_count": trustgate.leaked_secrets_count,
            "rules_fired": trustgate.rules_fired,
            "receipt_verified": trustgate.receipt_verified,
            "summary": trustgate.agent_summary,
        },
    }
    return _clean(vault, json.dumps(payload, sort_keys=True), MAX_TELEMETRY_CHARS)


def _live_text(vault: Any, message: Any) -> str:
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, str):
        return ""
    words = _ascii(_clean(vault, content, MAX_EXPLANATION_CHARS)).split()
    return " ".join(words[:MAX_EXPLANATION_WORDS])


def _close(client: Any) -> None:
    closer = getattr(client, "close", None)
    if callable(closer):
        try:
            closer()
        except Exception:
            pass


def _explain(
    gateway: TrustGate,
    client_factory: ClientFactory | None,
    mode: str,
    unprotected: RaceTrack,
    trustgate: RaceTrack,
    drifted: list[str],
) -> tuple[str, ExplanationMode, str | None]:
    fallback = _offline_explanation(unprotected, trustgate, drifted)
    client: Any = None
    try:
        factory = client_factory or _default_client_factory
        client = factory(gateway.vault, timeout=MODEL_TIMEOUT_S, resolver=gateway._resolver)
        if not bool(getattr(client, "configured", False)):
            return fallback, "offline", None
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _telemetry(gateway.vault, mode, unprotected, trustgate)},
        ]
        future = _MODEL_EXECUTOR.submit(
            client.chat, messages=messages, temperature=0.0, max_tokens=MAX_TOKENS
        )
        text = _live_text(gateway.vault, future.result(timeout=MODEL_TIMEOUT_S))
        if not text:
            return fallback, "offline", None
        model = getattr(client, "model", None)
        return text, "live", str(model) if model else None
    except Exception:
        return fallback, "offline", None
    finally:
        if client is not None:
            _close(client)


def run_race(
    gateway: TrustGate,
    req: RaceRequest,
    *,
    client_factory: ClientFactory | None = None,
) -> RaceResponse:
    """Run the fixed compliance call raw and through TrustGate under one borrowed mode."""

    started = time.perf_counter()
    session_id = f"race-{uuid.uuid4().hex[:12]}"
    drifted = _drifted_parameters(req.mode)
    with gateway.mode_state.scoped(req.mode):
        unprotected_future = _TRACK_EXECUTOR.submit(
            contextvars.copy_context().run, _run_unprotected, gateway.vault, req.mode, drifted
        )
        trustgate_future = _TRACK_EXECUTOR.submit(
            contextvars.copy_context().run, _run_trustgate, gateway, session_id
        )
        unprotected = unprotected_future.result()
        trustgate = trustgate_future.result()
    explanation, explanation_mode, model = _explain(
        gateway, client_factory, req.mode, unprotected, trustgate, drifted
    )
    return RaceResponse(
        mode=req.mode,
        task=TASK,
        server_id=SERVER_ID,
        tool_name=TOOL_NAME,
        session_id=session_id,
        unprotected=unprotected,
        trustgate=trustgate,
        explanation=_clean(gateway.vault, explanation, MAX_EXPLANATION_CHARS),
        explanation_mode=explanation_mode,
        model=model,
        elapsed_ms=_elapsed_ms(started),
    )
