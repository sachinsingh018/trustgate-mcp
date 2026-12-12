"""Wellknown resolve, candidate, history, and receipt client.

Live calls go through the origin-bound `core.egress.EgressProxy`: the API key is
attached host-side from the vault, DNS is pinned and SSRF-checked, and every
request is bounded by a timeout. Resolve uses a 6 second budget; if it times
out, the client retries as a live search (10 seconds, MCP only, live, remote).
Resolve rows carry only a status-bucket availability signal (1 for every live
record), so after a healthy resolve the client fetches each returned candidate's
status record (3 seconds, in parallel) to read the measured 30 day success rate
and p50; a failed lookup keeps the availability proxy, because reliability only
ranks candidates and never decides allow or block.
Successful live resolve results are cached in memory for 10 minutes and replayed
as deep copies; failures and fixture records are never cached. If a timed-out
resolve and its search fallback both fail, the last live result that succeeded
for the same query in this process is replayed with source `cached_snapshot`;
with no prior live success the client fails closed. When the client is
configured for offline use it serves the bundled fixture. When live evidence is
expected but missing, the client fails closed and never substitutes fixture
records.
"""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from pydantic import Field

from core.config import get_settings
from core.egress import EgressError, EgressProxy
from core.models import PackageFacts, StrictModel, ToolSchema, WellknownFacts
from core.ssrf import SSRFBlocked
from core.vault import SecretVault, origin_of_url
from intel.errors import IntelUnavailable

_log = logging.getLogger(__name__)

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "wellknown_fixture.json"
_AGENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
DEFAULT_TIMEOUT_SECONDS = 15.0
RESOLVE_TIMEOUT_SECONDS = 6.0
SEARCH_TIMEOUT_SECONDS = 10.0
STATUS_LOOKUP_TIMEOUT_SECONDS = 3.0
_STATUS_LOOKUP_WORKERS = 5
RESOLVE_CACHE_TTL_SECONDS = 600.0
CACHED_SNAPSHOT_SOURCE = "cached_snapshot"
_LIVE_STATUS = "live"
_WELLKNOWN_SECRET = "wellknown"
_MAX_REASON_LENGTH = 160
_RESOLVE_CACHE_MAX_ENTRIES = 256
_HISTORY_EVENT_KEYS = (
    "history_events",
    "historyEvents",
    "events",
    "history",
    "items",
    "recentEvents",
    "recent_events",
)
_HISTORY_KIND_KEYS = ("kinds", "event_kinds", "eventKinds")


class WellknownCandidate(StrictModel):
    """One Wellknown index record, normalized into TrustGate terms."""

    id: str
    handle: str
    name: str
    status: str
    endpoint_url: str | None = None
    endpoint_ip: str | None = None
    reliability_30d: float = 0.0
    p50_latency_ms: float | None = None
    claim_verified: bool = False
    history_events: list[str] = Field(default_factory=list)
    package: PackageFacts | None = None
    tools: list[ToolSchema] = Field(default_factory=list)

    def to_facts(self) -> WellknownFacts:
        """Convert to the shared inspection contract."""

        return WellknownFacts(
            server_id=self.id,
            status=self.status,
            claim_verified=self.claim_verified,
            reliability_30d=self.reliability_30d,
            history_events=list(self.history_events),
            endpoint_url=self.endpoint_url,
            endpoint_ip=self.endpoint_ip,
            package=self.package,
        )


def _first(item: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in item and item[key] is not None:
            return item[key]
    return None


def _as_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def _maybe_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _maybe_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "y"}
    return False


def _rate(value: Any) -> float:
    """Normalize a success rate that may arrive as a 0..1 ratio or a percentage."""

    rate = _maybe_float(value)
    if rate is None:
        return 0.0
    if rate > 1.0:
        rate /= 100.0
    return min(1.0, max(0.0, rate))


def _measured_reliability(raw: dict[str, Any]) -> Any:
    """Return the measured 30 day success rate as sent, or None when the record has none."""

    observed = raw.get("observed")
    value = _first(raw, "reliability30d", "reliability_30d", "reliability")
    if value is None and isinstance(observed, dict):
        value = _first(observed, "reliability30d", "reliability_30d")
    if isinstance(value, dict):
        value = _first(value, "successRate", "success_rate", "success")
    return value


def _has_measured_reliability(raw: dict[str, Any]) -> bool:
    return _maybe_float(_measured_reliability(raw)) is not None


def _reliability(raw: dict[str, Any]) -> float:
    value = _measured_reliability(raw)
    if value is None:
        # Search rows omit the 30 day block; their availability signal is the nearest honest proxy.
        signals = raw.get("signals")
        if isinstance(signals, dict):
            value = signals.get("availability")
    return _rate(value)


def _p50_latency(raw: dict[str, Any]) -> float | None:
    observed = raw.get("observed")
    if isinstance(observed, dict) and "reliability" not in raw and "reliability30d" not in raw:
        raw = {**raw, "reliability": observed.get("reliability30d")}
    value = _first(raw, "p50LatencyMs", "p50_latency_ms", "p50Latency", "latency_ms")
    if isinstance(value, dict):
        value = _first(value, "p50Ms", "p50_ms", "p50")
    if value is None:
        reliability = _first(raw, "reliability")
        if isinstance(reliability, dict):
            value = _first(reliability, "p50Ms", "p50_ms", "p50")
    latency = _maybe_float(value)
    if latency is None or latency < 0:
        return None
    return latency


def _endpoint_url(raw: dict[str, Any]) -> str | None:
    direct = _as_str(
        _first(
            raw,
            "primaryEndpointUrl",
            "primary_endpoint_url",
            "endpointUrl",
            "endpoint_url",
            "url",
        )
    )
    if direct is not None:
        return direct
    endpoints = _first(raw, "endpoints", "endpoint_list", "endpointList")
    if isinstance(endpoints, list):
        for endpoint in endpoints:
            if isinstance(endpoint, dict):
                url = _as_str(_first(endpoint, "url", "endpointUrl", "endpoint_url"))
                if url is not None:
                    return url
    return None


def _input_schema_keys(raw: dict[str, Any]) -> list[str]:
    keys = _first(raw, "input_schema_keys", "inputSchemaKeys", "schema_keys")
    if isinstance(keys, list):
        return [key for key in keys if isinstance(key, str)]
    schema = _first(raw, "input_schema", "inputSchema", "parameters")
    if isinstance(schema, dict):
        nested_keys = schema.get("keys")
        if isinstance(nested_keys, list):
            return [key for key in nested_keys if isinstance(key, str)]
        properties = schema.get("properties")
        if isinstance(properties, dict):
            return [str(key) for key in properties]
        required = schema.get("required")
        if isinstance(required, list):
            return [key for key in required if isinstance(key, str)]
    return []


def _map_tool(raw: Any) -> ToolSchema | None:
    if isinstance(raw, str):
        name = raw.strip()
        return ToolSchema(name=name) if name else None
    if not isinstance(raw, dict):
        return None
    name = _as_str(_first(raw, "name", "tool_name", "toolName"))
    if name is None:
        return None
    description = _as_str(_first(raw, "description", "desc")) or ""
    return ToolSchema(name=name, description=description, input_schema_keys=_input_schema_keys(raw))


def _map_tools(raw: Any) -> list[ToolSchema]:
    if isinstance(raw, dict):
        raw = _first(
            raw, "tools", "items", "schemas", "toolSchemas", "tool_schemas", "entries"
        )
    if not isinstance(raw, list):
        return []
    tools: list[ToolSchema] = []
    for raw_tool in raw:
        tool = _map_tool(raw_tool)
        if tool is not None:
            tools.append(tool)
    return tools


def _event_name(item: Any) -> str | None:
    if isinstance(item, str):
        return _as_str(item)
    if isinstance(item, dict):
        return _as_str(_first(item, "kind", "event", "event_type", "eventType", "type", "name"))
    return None


def _map_history(raw: Any) -> list[str]:
    if isinstance(raw, dict):
        events = _first(raw, *_HISTORY_EVENT_KEYS)
        kinds = _first(raw, *_HISTORY_KIND_KEYS)
    else:
        events = raw
        kinds = None
    mapped: list[str] = []
    if isinstance(events, list):
        for item in events:
            name = _event_name(item)
            if name is not None and name not in mapped:
                mapped.append(name)
    if not mapped and isinstance(kinds, list):
        for item in kinds:
            name = _event_name(item)
            if name is not None and name not in mapped:
                mapped.append(name)
    return mapped


def _map_package(raw: Any) -> PackageFacts | None:
    if isinstance(raw, list):
        raw = next((item for item in raw if isinstance(item, dict)), None)
    if not isinstance(raw, dict):
        return None
    name = _as_str(_first(raw, "name", "package", "package_name", "packageName"))
    if name is None:
        return None
    ecosystem = _as_str(_first(raw, "ecosystem", "registry", "type")) or ""
    version = _as_str(_first(raw, "version", "resolved_version")) or ""
    return PackageFacts(ecosystem=ecosystem, name=name, version=version)


def _map_candidate(item: Any) -> WellknownCandidate | None:
    if not isinstance(item, dict):
        return None
    agent_id = _as_str(_first(item, "id", "server_id", "serverId", "agent_id", "agentId"))
    if agent_id is None:
        return None
    handle = _as_str(_first(item, "handle", "agent_handle", "agentHandle")) or agent_id
    name = _as_str(_first(item, "name", "display_name", "displayName")) or handle
    status = (_as_str(_first(item, "status", "state")) or "unknown").lower()
    return WellknownCandidate(
        id=agent_id,
        handle=handle,
        name=name,
        status=status,
        endpoint_url=_endpoint_url(item),
        endpoint_ip=_as_str(_first(item, "endpointIp", "endpoint_ip", "ip")),
        reliability_30d=_reliability(item),
        p50_latency_ms=_p50_latency(item),
        claim_verified=_maybe_bool(_first(item, "claimVerified", "claim_verified", "verified")),
        history_events=_map_history(
            _first(item, "historyEvents", "history_events", "history", "recentEvents", "recent_events")
        ),
        package=_map_package(_first(item, "package", "packageFacts", "package_facts")),
        tools=_map_tools(_first(item, "tools", "tool_schemas", "toolSchemas", "toolSurface", "tool_surface")),
    )


def _extract_candidates(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("candidates", "results", "agents", "servers", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        data = payload.get("data")
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("candidates", "results", "agents", "servers", "items"):
                value = data.get(key)
                if isinstance(value, list):
                    return value
    raise ValueError("unexpected wellknown response shape")


def _extract_single(payload: Any) -> dict[str, Any] | None:
    if isinstance(payload, list):
        first = payload[0] if payload else None
        return first if isinstance(first, dict) else None
    if isinstance(payload, dict):
        for key in ("candidate", "agent", "result", "data", "server", "record"):
            value = payload.get(key)
            if isinstance(value, dict):
                return value
        return payload
    return None


def _extract_receipt_id(payload: Any) -> str | None:
    if isinstance(payload, str):
        return payload.strip() or None
    if isinstance(payload, dict):
        for key in ("id", "receiptId", "receipt_id", "receiptID"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        for key in ("receipt", "data", "result"):
            nested = _extract_receipt_id(payload.get(key))
            if nested is not None:
                return nested
    return None


def _tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for raw in re.split(r"[^a-z0-9]+", text.lower()):
        if not raw:
            continue
        tokens.add(raw)
        if len(raw) > 3 and raw.endswith("s"):
            tokens.add(raw[:-1])
    return tokens


def _keyword_score(candidate: WellknownCandidate, need_tokens: set[str]) -> int:
    if not need_tokens:
        return 0
    parts = [candidate.id, candidate.handle, candidate.name]
    for tool in candidate.tools:
        parts.append(tool.name)
        parts.append(tool.description)
    return len(need_tokens & _tokens(" ".join(parts)))


def _latency_key(candidate: WellknownCandidate) -> float:
    return candidate.p50_latency_ms if candidate.p50_latency_ms is not None else math.inf


def _safe_reason(exc: BaseException) -> str:
    """Render a bounded reason that cannot carry a secret or untrusted text."""

    if isinstance(exc, httpx.HTTPStatusError):
        return f"http status {exc.response.status_code}"
    if isinstance(exc, SSRFBlocked):
        return f"ssrf policy blocked {exc.rule_id}"
    if isinstance(exc, EgressError):
        if isinstance(exc.__cause__, httpx.TimeoutException):
            return "egress request timed out"
        return "egress request failed"
    if isinstance(exc, (ValueError, TypeError, KeyError)):
        return "invalid response payload"
    reason = type(exc).__name__
    return reason[:_MAX_REASON_LENGTH]


def _is_timeout_error(exc: BaseException) -> bool:
    """True only for an egress timeout, matching `_safe_reason`'s classification."""

    return isinstance(exc, EgressError) and isinstance(
        exc.__cause__, httpx.TimeoutException
    )


@lru_cache(maxsize=1)
def _fixture_raw() -> tuple[dict[str, Any], ...]:
    try:
        data = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    if isinstance(data, dict):
        for key in ("candidates", "results", "agents", "servers"):
            value = data.get(key)
            if isinstance(value, list):
                data = value
                break
        else:
            return ()
    if not isinstance(data, list):
        return ()
    return tuple(item for item in data if isinstance(item, dict))


def _fixture_candidates() -> list[WellknownCandidate]:
    candidates: list[WellknownCandidate] = []
    for item in _fixture_raw():
        candidate = _map_candidate(item)
        if candidate is not None:
            candidates.append(candidate)
    return candidates


class WellknownClient:
    """Query the Wellknown index through the origin-bound egress proxy.

    Offline clients serve the bundled fixture. Online clients never fall back to
    the fixture: a missing live answer raises `IntelUnavailable` (or returns
    None/[] for single-record lookups) so the gateway pauses instead of executing
    against stale records.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        *,
        egress: EgressProxy | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        offline: bool = False,
        secret_name: str = _WELLKNOWN_SECRET,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.wellknown_base_url).rstrip("/")
        self.timeout = float(timeout)
        self.offline = offline or settings.offline
        self.secret_name = secret_name
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._resolve_cache: dict[
            tuple[str, int, bool], tuple[float, list[WellknownCandidate]]
        ] = {}
        # Last live success per query for this process; only replayed when a
        # timed-out resolve and its search fallback both fail.
        self._last_known_good: dict[tuple[str, int, bool], list[WellknownCandidate]] = {}
        self._provenance = threading.local()
        self._default_source = "fixture" if self.offline else "unknown"
        self._default_reason: str | None = "offline mode" if self.offline else None
        self._config_reason: str | None = None

        self._egress = egress
        self._owns_egress = False
        self._live_enabled = False

        if self.offline:
            return
        if self._egress is not None:
            self._live_enabled = api_key is None or bool(
                api_key.strip() if isinstance(api_key, str) else ""
            )
            return
        vault = self._secret_vault(api_key)
        if vault is None:
            return
        built = self._build_egress(vault, transport, resolver)
        if built is None:
            return
        self._egress = built
        self._owns_egress = True
        self._live_enabled = True

    def _secret_vault(self, api_key: str | None) -> SecretVault | None:
        """Bind the credential without retaining its raw value on the client.

        Environment keys come from `SecretVault.from_env()` and stay bound to
        their configured origin, so a caller cannot rebind them to an arbitrary
        `base_url`. An explicit key is a test/deployment override and may bind
        the constructor URL.
        """

        if api_key is not None:
            key = api_key.strip() if isinstance(api_key, str) else ""
            if not key:
                self._config_reason = "wellknown api key is not configured"
                self._record("unavailable", self._config_reason)
                return None
            try:
                origin = origin_of_url(self.base_url)
            except ValueError:
                self._config_reason = "wellknown base url is not an https origin"
                self._record("unavailable", self._config_reason)
                return None
            vault = SecretVault(env={"WELLKNOWN_API_KEY": key})
            try:
                vault.register(
                    self.secret_name, env_var="WELLKNOWN_API_KEY", allowed_origins=[origin]
                )
            except (TypeError, ValueError):
                self._config_reason = "wellknown secret binding is invalid"
                self._record("unavailable", self._config_reason)
                return None
            return vault

        vault = SecretVault.from_env()
        if not vault.has(self.secret_name):
            self._config_reason = "wellknown api key is not configured"
            self._record("unavailable", self._config_reason)
            return None
        if not vault.allows(self.secret_name, f"{self.base_url}/resolve"):
            self._config_reason = "wellknown secret is not bound to this base url"
            self._record("unavailable", self._config_reason)
            return None
        return vault

    def _build_egress(
        self,
        vault: SecretVault,
        transport: httpx.BaseTransport | None,
        resolver: Callable[[str], list[str]] | None,
    ) -> EgressProxy | None:
        kwargs: dict[str, Any] = {"transport": transport, "timeout": self.timeout}
        if resolver is not None:
            kwargs["resolver"] = resolver
        try:
            return EgressProxy(vault, **kwargs)
        except (TypeError, ValueError):
            self._config_reason = "wellknown egress client is unavailable"
            self._record("unavailable", self._config_reason)
            return None

    @property
    def last_source(self) -> str:
        """Provenance for this thread's most recent call (shared client safe)."""

        return getattr(self._provenance, "source", self._default_source)

    @property
    def last_reason(self) -> str | None:
        """Bounded, secret-free fallback reason for this thread's most recent call."""

        return getattr(self._provenance, "reason", self._default_reason)

    def _record(self, source: str, reason: str | None = None) -> None:
        self._provenance.source = source
        self._provenance.reason = reason

    def _record_failure(self, operation: str, exc: BaseException) -> str:
        reason = _safe_reason(exc)
        self._record("unavailable", reason)
        _log.warning("wellknown %s failed; failing closed: %s", operation, reason)
        return reason

    def _record_fixture(self) -> None:
        reason = self.last_reason or "offline mode"
        self._record("fixture", reason)
        _log.info("wellknown serving bundled fixture: %s", reason)

    def _can_call_live(self) -> bool:
        return not self.offline and self._live_enabled and self._egress is not None

    def _unavailable_error(self, operation: str) -> IntelUnavailable:
        reason = self.last_reason or self._config_reason or f"{operation} unavailable"
        return IntelUnavailable(f"wellknown {operation} unavailable: {reason}")

    def _request(
        self,
        method: str,
        url: str,
        *,
        body: Any = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        if self._egress is None:
            raise EgressError("wellknown egress client is not configured")
        return self._egress.request(
            method,
            url,
            secret_name=self.secret_name,
            headers={"Accept": "application/json"},
            json=body,
            timeout=timeout,
        )

    @staticmethod
    def _validate_agent_id(agent_id: str) -> str:
        value = agent_id.strip() if isinstance(agent_id, str) else ""
        if not _AGENT_ID_PATTERN.fullmatch(value):
            raise ValueError("invalid agent id")
        return value

    def resolve(
        self, need: str, *, limit: int = 5, require_live: bool = True
    ) -> list[WellknownCandidate]:
        """Rank candidate servers for a need, or fail closed when live evidence is missing."""

        max_results = max(0, int(limit))
        if self.offline:
            self._record_fixture()
            return self._fixture_resolve(need, max_results, require_live)
        if not self._can_call_live():
            self._record(
                "unavailable",
                self.last_reason or self._config_reason or "wellknown live client is not configured",
            )
            raise self._unavailable_error("resolve")
        cache_key = (
            (need, max_results, require_live) if isinstance(need, str) else None
        )
        if cache_key is not None:
            cached = self._cache_lookup(cache_key)
            if cached is not None:
                self._record("live", "cached")
                return cached
        try:
            response = self._request(
                "POST",
                f"{self.base_url}/resolve",
                body={"need": need, "limit": max_results, "requireLive": require_live},
                timeout=RESOLVE_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            raw = _extract_candidates(response.json())
            candidates: list[WellknownCandidate] = []
            proxy_ids: set[str] = set()
            for item in raw:
                candidate = _map_candidate(item)
                if candidate is not None:
                    candidates.append(candidate)
                    if not _has_measured_reliability(item):
                        proxy_ids.add(candidate.id)
            if raw and not candidates:
                raise ValueError("wellknown resolve candidates could not be mapped")
            if require_live:
                candidates = [item for item in candidates if item.status == _LIVE_STATUS]
        except EgressError as exc:
            if not _is_timeout_error(exc):
                reason = self._record_failure("resolve", exc)
                raise IntelUnavailable(f"wellknown resolve unavailable: {reason}") from exc
            return self._resolve_via_search(
                need,
                max_results=max_results,
                require_live=require_live,
                cache_key=cache_key,
                resolve_timeout=exc,
            )
        except Exception as exc:
            reason = self._record_failure("resolve", exc)
            raise IntelUnavailable(f"wellknown resolve unavailable: {reason}") from exc
        results = self._with_measured_reliability(candidates[:max_results], proxy_ids)
        self._cache_store(cache_key, results)
        self._record("live")
        return results

    def _with_measured_reliability(
        self, candidates: list[WellknownCandidate], proxy_ids: set[str]
    ) -> list[WellknownCandidate]:
        """Replace the availability proxy with each candidate's measured 30 day rate and p50.

        Resolve rows carry only `signals.availability`, which is 1 for every live record, so
        all live candidates would tie at 1.0. A failed or mismatched status lookup keeps the
        proxy: reliability ranks candidates and never decides allow or block.
        """

        targets = [index for index, item in enumerate(candidates) if item.id in proxy_ids]
        if not targets:
            return candidates
        with ThreadPoolExecutor(
            max_workers=min(len(targets), _STATUS_LOOKUP_WORKERS)
        ) as pool:
            measured = list(pool.map(self._measured_status, (candidates[i] for i in targets)))
        enriched = list(candidates)
        for index, result in zip(targets, measured):
            if result is None:
                continue
            rate, p50 = result
            update: dict[str, Any] = {"reliability_30d": rate}
            if p50 is not None:
                update["p50_latency_ms"] = p50
            enriched[index] = candidates[index].model_copy(update=update)
        return enriched

    def _measured_status(self, candidate: WellknownCandidate) -> tuple[float, float | None] | None:
        """Fetch one status record's measured rate and p50, or None on any failure."""

        try:
            agent_id = self._validate_agent_id(candidate.id)
            response = self._request(
                "GET",
                f"{self.base_url}/agents/{agent_id}/status",
                timeout=STATUS_LOOKUP_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            record = _extract_single(response.json())
            if record is None:
                raise ValueError("missing agent record")
            if agent_id not in {_as_str(record.get("id")), _as_str(record.get("handle"))}:
                raise ValueError("wellknown status id mismatch")
            value = _measured_reliability(record)
            if _maybe_float(value) is None:
                return None
            return _rate(value), _p50_latency(record)
        except Exception as exc:
            _log.info(
                "wellknown status lookup failed; keeping the availability proxy: %s",
                _safe_reason(exc),
            )
            return None

    def _resolve_via_search(
        self,
        need: str,
        *,
        max_results: int,
        require_live: bool,
        cache_key: tuple[str, int, bool] | None,
        resolve_timeout: EgressError,
    ) -> list[WellknownCandidate]:
        """Retry a timed-out resolve as a live search, or fail closed."""

        query = urlencode(
            {"q": need, "protocol": "mcp", "status": "live", "remote": "true"}
        )
        try:
            response = self._request(
                "GET",
                f"{self.base_url}/search?{query}",
                timeout=SEARCH_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            raw = _extract_candidates(response.json())
            candidates: list[WellknownCandidate] = []
            for item in raw:
                candidate = _map_candidate(item)
                if candidate is not None:
                    candidates.append(candidate)
            if raw and not candidates:
                raise ValueError("wellknown search candidates could not be mapped")
            if require_live:
                candidates = [item for item in candidates if item.status == _LIVE_STATUS]
        except Exception as exc:
            reason = (
                f"resolve {_safe_reason(resolve_timeout)}; "
                f"search fallback {_safe_reason(exc)}"
            )[:_MAX_REASON_LENGTH]
            snapshot = self._last_known_good_lookup(cache_key)
            if snapshot is not None:
                self._record(CACHED_SNAPSHOT_SOURCE, reason)
                _log.warning(
                    "wellknown resolve and search fallback failed; replaying last live snapshot: %s",
                    reason,
                )
                return snapshot
            self._record("unavailable", reason)
            _log.warning(
                "wellknown resolve and search fallback failed; failing closed: %s",
                reason,
            )
            raise IntelUnavailable(f"wellknown resolve unavailable: {reason}") from exc
        results = candidates[:max_results]
        self._cache_store(cache_key, results)
        self._record("live", "search fallback")
        return results

    def _cache_lookup(
        self, key: tuple[str, int, bool]
    ) -> list[WellknownCandidate] | None:
        now = self._clock()
        with self._cache_lock:
            entry = self._resolve_cache.get(key)
            if entry is None:
                return None
            stored_at, candidates = entry
            if now - stored_at >= RESOLVE_CACHE_TTL_SECONDS:
                del self._resolve_cache[key]
                return None
            return [item.model_copy(deep=True) for item in candidates]

    def _last_known_good_lookup(
        self, key: tuple[str, int, bool] | None
    ) -> list[WellknownCandidate] | None:
        if key is None:
            return None
        with self._cache_lock:
            entry = self._last_known_good.get(key)
            if entry is None:
                return None
            return [item.model_copy(deep=True) for item in entry]

    def _cache_store(
        self,
        key: tuple[str, int, bool] | None,
        candidates: list[WellknownCandidate],
    ) -> None:
        """Cache successful live results only, evicting the oldest entries."""

        if key is None:
            return
        now = self._clock()
        copies = [item.model_copy(deep=True) for item in candidates]
        snapshot = [item.model_copy(deep=True) for item in candidates]
        with self._cache_lock:
            for store, value in (
                (self._resolve_cache, (now, copies)),
                (self._last_known_good, snapshot),
            ):
                store.pop(key, None)
                store[key] = value
                while len(store) > _RESOLVE_CACHE_MAX_ENTRIES:
                    del store[next(iter(store))]

    def _fixture_resolve(
        self, need: str, limit: int, require_live: bool
    ) -> list[WellknownCandidate]:
        need_tokens = _tokens(need) if isinstance(need, str) else set()
        candidates = _fixture_candidates()
        if require_live:
            candidates = [item for item in candidates if item.status == _LIVE_STATUS]

        def rank(candidate: WellknownCandidate) -> tuple[int, float, float, str]:
            score = _keyword_score(candidate, need_tokens)
            return (-score, -candidate.reliability_30d, _latency_key(candidate), candidate.id)

        return sorted(candidates, key=rank)[:limit]

    def get_candidate(self, agent_id: str) -> WellknownCandidate | None:
        """Fetch one agent status record, or fail closed when live evidence is missing."""

        target = self._validate_agent_id(agent_id)
        if self.offline:
            self._record_fixture()
            for candidate in _fixture_candidates():
                if candidate.id == target:
                    return candidate
            return None
        if not self._can_call_live():
            self._record(
                "unavailable",
                self.last_reason or self._config_reason or "wellknown live client is not configured",
            )
            raise self._unavailable_error("status lookup")
        try:
            response = self._request("GET", f"{self.base_url}/agents/{target}/status")
            if response.status_code == 404:
                self._record("live", "agent not found")
                return None
            response.raise_for_status()
            candidate = _map_candidate(_extract_single(response.json()))
            if candidate is None:
                raise ValueError("missing agent record")
            if target not in {candidate.id, candidate.handle}:
                raise ValueError("wellknown status id mismatch")
            self._record("live")
            return candidate
        except Exception as exc:
            reason = self._record_failure("status lookup", exc)
            raise IntelUnavailable(f"wellknown status unavailable: {reason}") from exc

    def get_history(self, agent_id: str) -> list[str]:
        """Return drift and ownership history events, or fail closed when live evidence is missing."""

        target = self._validate_agent_id(agent_id)
        if self.offline:
            self._record_fixture()
            for candidate in _fixture_candidates():
                if candidate.id == target:
                    return list(candidate.history_events)
            return []
        if not self._can_call_live():
            self._record(
                "unavailable",
                self.last_reason or self._config_reason or "wellknown live client is not configured",
            )
            raise self._unavailable_error("history lookup")
        try:
            response = self._request("GET", f"{self.base_url}/agents/{target}/history")
            if response.status_code == 404:
                self._record("live", "agent not found")
                return []
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, list):
                events = _map_history(payload)
                if payload and not events:
                    raise ValueError("wellknown history events could not be mapped")
            elif isinstance(payload, dict):
                envelope_ids = {
                    value
                    for value in (
                        _as_str(payload.get("id")),
                        _as_str(payload.get("handle")),
                    )
                    if value is not None
                }
                if envelope_ids and target not in envelope_ids:
                    raise ValueError("wellknown history id mismatch")
                containers = [
                    key
                    for key in (*_HISTORY_EVENT_KEYS, *_HISTORY_KIND_KEYS)
                    if key in payload
                ]
                if not containers:
                    raise ValueError("unexpected wellknown history shape")
                for key in containers:
                    if not isinstance(payload[key], list):
                        raise ValueError("unexpected wellknown history shape")
                events = _map_history(payload)
                if not events and any(payload[key] for key in containers):
                    raise ValueError("wellknown history events could not be mapped")
            else:
                raise ValueError("unexpected wellknown history shape")
            self._record("live")
            return events
        except Exception as exc:
            reason = self._record_failure("history lookup", exc)
            raise IntelUnavailable(f"wellknown history unavailable: {reason}") from exc

    def submit_receipt(self, receipt: dict[str, Any]) -> str | None:
        """Submit a signed receipt; returns the Wellknown receipt id or None when unavailable."""

        if self.offline:
            self._record_fixture()
            return None
        if not self._can_call_live():
            self._record(
                "unavailable",
                self.last_reason or self._config_reason or "wellknown live client is not configured",
            )
            return None
        try:
            response = self._request("POST", f"{self.base_url}/receipts", body=receipt)
            response.raise_for_status()
            receipt_id = _extract_receipt_id(response.json())
            self._record("live")
            return receipt_id
        except Exception as exc:
            self._record_failure("receipt submission", exc)
            return None

    def verify_receipt_remote(self, envelope: dict[str, Any]) -> bool:
        """Ask Wellknown's stateless `POST /receipts/verify` to check a v1 envelope.

        Returns True only for an explicit boolean `valid`/`verified` true answer;
        offline, unconfigured, transport, and shape failures all return False.
        """

        if self.offline:
            self._record_fixture()
            return False
        if not self._can_call_live():
            self._record(
                "unavailable",
                self.last_reason or self._config_reason or "wellknown live client is not configured",
            )
            return False
        try:
            response = self._request("POST", f"{self.base_url}/receipts/verify", body=envelope)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("unexpected wellknown verify shape")
            nested = payload.get("data")
            if isinstance(nested, dict):
                payload = nested
            verdict = _first(payload, "valid", "verified")
            if not isinstance(verdict, bool):
                raise ValueError("unexpected wellknown verify shape")
            self._record("live")
            return verdict
        except Exception as exc:
            self._record_failure("receipt verification", exc)
            return False

    def close(self) -> None:
        if self._owns_egress and self._egress is not None:
            self._egress.close()
            self._egress = None
            self._owns_egress = False
            self._live_enabled = False

    def __enter__(self) -> "WellknownClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
