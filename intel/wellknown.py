"""Wellknown resolve, candidate, history, and receipt client with fixture fallback."""

from __future__ import annotations

import json
import math
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from pydantic import Field

from core.config import get_settings
from core.models import PackageFacts, StrictModel, ToolSchema, WellknownFacts

_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "wellknown_fixture.json"
_AGENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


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


def _map_history(raw: Any) -> list[str]:
    if isinstance(raw, dict):
        raw = _first(raw, "history_events", "historyEvents", "events", "history", "items") or []
    if not isinstance(raw, list):
        return []
    events: list[str] = []
    for item in raw:
        if isinstance(item, str):
            if item.strip():
                events.append(item.strip())
        elif isinstance(item, dict):
            name = _as_str(_first(item, "event", "event_type", "eventType", "type", "name"))
            if name is not None:
                events.append(name)
    return events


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
    raw_tools = _first(item, "tools", "tool_schemas", "toolSchemas") or []
    tools: list[ToolSchema] = []
    if isinstance(raw_tools, list):
        for raw_tool in raw_tools:
            tool = _map_tool(raw_tool)
            if tool is not None:
                tools.append(tool)
    return WellknownCandidate(
        id=agent_id,
        handle=handle,
        name=name,
        status=status,
        endpoint_url=_as_str(_first(item, "endpointUrl", "endpoint_url", "url")),
        endpoint_ip=_as_str(_first(item, "endpointIp", "endpoint_ip", "ip")),
        reliability_30d=_maybe_float(_first(item, "reliability30d", "reliability_30d", "reliability")) or 0.0,
        p50_latency_ms=_maybe_float(
            _first(item, "p50LatencyMs", "p50_latency_ms", "p50Latency", "latency_ms")
        ),
        claim_verified=_maybe_bool(_first(item, "claimVerified", "claim_verified", "verified")),
        history_events=_map_history(_first(item, "historyEvents", "history_events", "history")),
        package=_map_package(_first(item, "package", "packageFacts", "package_facts")),
        tools=tools,
    )


def _extract_candidates(payload: Any) -> list[Any]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("results", "candidates", "agents", "servers"):
            value = payload.get(key)
            if isinstance(value, list):
                return value
        data = payload.get("data")
        if isinstance(data, list):
            return data
    raise ValueError("unexpected wellknown response shape")


def _extract_single(payload: Any) -> dict[str, Any] | None:
    if isinstance(payload, list):
        first = payload[0] if payload else None
        return first if isinstance(first, dict) else None
    if isinstance(payload, dict):
        for key in ("candidate", "agent", "result", "data", "server"):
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


def _sort_by_quality(candidates: list[WellknownCandidate]) -> list[WellknownCandidate]:
    return sorted(candidates, key=lambda item: (-item.reliability_30d, _latency_key(item), item.id))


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
    """Query the Wellknown index, with a bundled fixture used whenever live data is unavailable."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 5.0,
        offline: bool = False,
    ) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.wellknown_base_url).rstrip("/")
        key = api_key if api_key is not None else os.environ.get("WELLKNOWN_API_KEY", "")
        self._api_key = key.strip()
        self._transport = transport
        self._timeout = timeout
        self.offline = offline or settings.offline
        self.last_source = "fixture"

    def _can_call_live(self) -> bool:
        return not self.offline and bool(self._api_key)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        return headers

    def _request(self, method: str, url: str, *, body: Any = None) -> httpx.Response:
        with httpx.Client(transport=self._transport, timeout=self._timeout) as client:
            return client.request(method, url, json=body, headers=self._headers())

    @staticmethod
    def _validate_agent_id(agent_id: str) -> str:
        value = agent_id.strip() if isinstance(agent_id, str) else ""
        if not _AGENT_ID_PATTERN.fullmatch(value):
            raise ValueError("invalid agent id")
        return value

    def resolve(
        self, need: str, *, limit: int = 5, require_live: bool = True
    ) -> list[WellknownCandidate]:
        """Rank candidate servers for a need, falling back to the bundled fixture on any failure."""

        max_results = max(0, int(limit))
        if self._can_call_live():
            try:
                response = self._request(
                    "POST",
                    f"{self.base_url}/resolve",
                    body={"need": need, "limit": max_results, "requireLive": require_live},
                )
                response.raise_for_status()
                raw = _extract_candidates(response.json())
                candidates = [
                    candidate
                    for candidate in (_map_candidate(item) for item in raw)
                    if candidate is not None
                ]
                if require_live:
                    candidates = [item for item in candidates if item.status == "live"]
                self.last_source = "live"
                return _sort_by_quality(candidates)[:max_results]
            except Exception:
                pass
        self.last_source = "fixture"
        return self._fixture_resolve(need, max_results, require_live)

    def _fixture_resolve(
        self, need: str, limit: int, require_live: bool
    ) -> list[WellknownCandidate]:
        need_tokens = _tokens(need) if isinstance(need, str) else set()
        candidates = _fixture_candidates()
        if require_live:
            candidates = [item for item in candidates if item.status == "live"]

        def rank(candidate: WellknownCandidate) -> tuple[int, float, float, str]:
            score = _keyword_score(candidate, need_tokens)
            return (-score, -candidate.reliability_30d, _latency_key(candidate), candidate.id)

        return sorted(candidates, key=rank)[:limit]

    def get_candidate(self, agent_id: str) -> WellknownCandidate | None:
        """Fetch one agent record by id, falling back to the fixture when live data is unavailable."""

        target = self._validate_agent_id(agent_id)
        if self._can_call_live():
            try:
                response = self._request("GET", f"{self.base_url}/agents/{target}/status")
                response.raise_for_status()
                candidate = _map_candidate(_extract_single(response.json()))
                if candidate is not None:
                    return candidate
            except Exception:
                pass
        for candidate in _fixture_candidates():
            if candidate.id == target:
                return candidate
        return None

    def get_history(self, agent_id: str) -> list[str]:
        """Return drift and ownership history events for one agent."""

        target = self._validate_agent_id(agent_id)
        if self._can_call_live():
            try:
                response = self._request("GET", f"{self.base_url}/agents/{target}/history")
                response.raise_for_status()
                return _map_history(response.json())
            except Exception:
                pass
        for candidate in _fixture_candidates():
            if candidate.id == target:
                return list(candidate.history_events)
        return []

    def submit_receipt(self, receipt: dict[str, Any]) -> str | None:
        """Submit a signed receipt; returns the Wellknown receipt id or None when unavailable."""

        if not self._can_call_live():
            return None
        try:
            response = self._request("POST", f"{self.base_url}/receipts", body=receipt)
            response.raise_for_status()
            return _extract_receipt_id(response.json())
        except Exception:
            return None
