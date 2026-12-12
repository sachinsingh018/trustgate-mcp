"""Tests for Wellknown resolve timeouts: search fallback, TTL cache, per-request timeouts."""

from __future__ import annotations

import httpx
import pytest

from core.egress import EgressProxy
from core.vault import SecretVault
from intel.errors import IntelUnavailable
from intel.wellknown import (
    CACHED_SNAPSHOT_SOURCE,
    DEFAULT_TIMEOUT_SECONDS,
    RESOLVE_CACHE_TTL_SECONDS,
    RESOLVE_TIMEOUT_SECONDS,
    SEARCH_TIMEOUT_SECONDS,
    WellknownClient,
)

_PINNED_IP = "93.184.216.34"
_ORIGIN = "https://wellknown.test"
_BASE_URL = f"{_ORIGIN}/api/v1"
_RESOLVE_PATH = "/api/v1/resolve"
_SEARCH_PATH = "/api/v1/search"


def _fake_key() -> str:
    return "wk_live_" + "0" * 32


def _go_online(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")


def _make_egress(handler: object) -> EgressProxy:
    vault = SecretVault(env={"WELLKNOWN_API_KEY": _fake_key()})
    vault.register("wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=[_ORIGIN])
    return EgressProxy(
        vault,
        resolver=lambda host: [_PINNED_IP],
        transport=httpx.MockTransport(handler),
        timeout=DEFAULT_TIMEOUT_SECONDS,
    )


def _client(handler: object, **kwargs: object) -> WellknownClient:
    return WellknownClient(base_url=_BASE_URL, egress=_make_egress(handler), **kwargs)


class _Clock:
    """Deterministic monotonic clock for cache expiry tests."""

    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _candidate(agent_id: str, status: str = "live") -> dict[str, object]:
    return {
        "id": agent_id,
        "handle": agent_id,
        "name": f"{agent_id} server",
        "status": status,
        "primaryEndpointUrl": f"https://{agent_id}.example/mcp",
    }


def _resolve_payload() -> dict[str, object]:
    return {
        "candidates": [
            _candidate("alpha"),
            _candidate("zombie", "dead"),
            _candidate("gamma"),
        ]
    }


def _search_payload() -> dict[str, object]:
    return {
        "items": [
            _candidate("delta"),
            _candidate("dead-two", "dead"),
            _candidate("echo"),
        ]
    }


def _is_status_lookup(request: httpx.Request) -> bool:
    """Reliability lookups for rows without a measured rate (see test_wellknown_reliability_fallback)."""

    return request.url.path.endswith("/status")


def _resolve_server_error(request: httpx.Request) -> httpx.Response:
    return httpx.Response(500, request=request, json={"error": "internal"})


def test_resolve_timeout_falls_back_to_live_search(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == _RESOLVE_PATH:
            raise httpx.ReadTimeout("slow resolve", request=request)
        return httpx.Response(200, request=request, json=_search_payload())

    client = _client(handler)
    results = client.resolve("summarize filings")

    assert [item.id for item in results] == ["delta", "echo"]
    assert client.last_source == "live"
    assert client.last_reason == "search fallback"
    assert len(calls) == 2
    assert calls[0].method == "POST"
    assert calls[0].url.path == _RESOLVE_PATH
    assert calls[1].method == "GET"
    assert calls[1].url.path == _SEARCH_PATH
    assert calls[1].url.host == _PINNED_IP
    assert dict(calls[1].url.params) == {
        "q": "summarize filings",
        "protocol": "mcp",
        "status": "live",
        "remote": "true",
    }


def test_resolve_and_search_timeouts_fail_closed(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ReadTimeout("slow", request=request)

    client = _client(handler)
    with pytest.raises(IntelUnavailable) as excinfo:
        client.resolve("summarize filings")

    message = str(excinfo.value)
    assert "resolve" in message
    assert "search fallback" in message
    assert _fake_key() not in message
    assert client.last_source == "unavailable"
    assert client.last_reason == (
        "resolve egress request timed out; search fallback egress request timed out"
    )
    assert len(calls) == 2


def test_resolve_http_error_fails_closed_without_search(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return _resolve_server_error(request)

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.resolve("summarize filings")

    assert len(calls) == 1
    assert calls[0].url.path == _RESOLVE_PATH
    assert client.last_reason == "http status 500"


def test_non_timeout_egress_failure_does_not_search(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("connection refused", request=request)

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.resolve("summarize filings")

    assert len(calls) == 1
    assert client.last_reason == "egress request failed"


def test_unmappable_search_records_fail_closed(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == _RESOLVE_PATH:
            raise httpx.ReadTimeout("slow resolve", request=request)
        return httpx.Response(200, request=request, json={"items": ["not-a-record"]})

    client = _client(handler)
    with pytest.raises(IntelUnavailable) as excinfo:
        client.resolve("summarize filings")

    message = str(excinfo.value)
    assert "timed out" in message
    assert "invalid response payload" in message
    assert client.last_source == "unavailable"
    assert len(calls) == 2


def test_failed_resolve_is_not_cached(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return _resolve_server_error(request)

    client = _client(handler)
    for _ in range(2):
        with pytest.raises(IntelUnavailable):
            client.resolve("summarize filings")

    assert len(calls) == 2
    assert all(call.url.path == _RESOLVE_PATH for call in calls)
    assert client.last_reason == "http status 500"


def test_search_fallback_result_is_cached_within_ttl(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    clock = _Clock()

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == _RESOLVE_PATH:
            raise httpx.ReadTimeout("slow resolve", request=request)
        return httpx.Response(200, request=request, json=_search_payload())

    client = _client(handler, clock=clock)
    first = client.resolve("summarize filings")
    clock.advance(RESOLVE_CACHE_TTL_SECONDS / 2)
    second = client.resolve("summarize filings")

    assert [item.id for item in second] == ["delta", "echo"]
    assert second[0] is not first[0]
    assert len(calls) == 2
    assert client.last_source == "live"
    assert client.last_reason == "cached"

    first[0].name = "mutated by caller"
    third = client.resolve("summarize filings")
    assert third[0].name == "delta server"
    assert len(calls) == 2


def test_resolve_cache_expires_after_ttl(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    clock = _Clock()

    def handler(request: httpx.Request) -> httpx.Response:
        if _is_status_lookup(request):
            return httpx.Response(404, request=request)
        calls.append(request)
        return httpx.Response(200, request=request, json=_resolve_payload())

    client = _client(handler, clock=clock)
    assert [item.id for item in client.resolve("summarize filings")] == ["alpha", "gamma"]
    clock.advance(RESOLVE_CACHE_TTL_SECONDS)
    assert [item.id for item in client.resolve("summarize filings")] == ["alpha", "gamma"]

    assert len(calls) == 2
    assert all(call.url.path == _RESOLVE_PATH for call in calls)
    assert client.last_reason is None


def test_per_request_timeouts_reach_the_transport(monkeypatch):
    _go_online(monkeypatch)
    timeouts: list[dict[str, float]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(dict(request.extensions["timeout"]))
        if request.url.path == _RESOLVE_PATH:
            raise httpx.ReadTimeout("slow resolve", request=request)
        return httpx.Response(200, request=request, json=_search_payload())

    client = _client(handler)
    client.resolve("summarize filings")

    assert client.timeout == DEFAULT_TIMEOUT_SECONDS
    assert len(timeouts) == 2
    assert timeouts[0]["read"] == RESOLVE_TIMEOUT_SECONDS == 6.0
    assert timeouts[1]["read"] == SEARCH_TIMEOUT_SECONDS == 10.0


class _Outage:
    """Serves live resolve results until `down` is set, then times out everything."""

    def __init__(self) -> None:
        self.down = False
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if _is_status_lookup(request):
            return httpx.Response(404, request=request)
        self.calls.append(request)
        if self.down:
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, request=request, json=_resolve_payload())


def test_timeout_after_live_success_serves_cached_live_snapshot(monkeypatch):
    _go_online(monkeypatch)
    clock = _Clock()
    outage = _Outage()
    client = _client(outage, clock=clock)
    first = client.resolve("summarize filings")
    assert client.last_source == "live"

    outage.down = True
    clock.advance(RESOLVE_CACHE_TTL_SECONDS * 3)
    snapshot = client.resolve("summarize filings")

    assert [item.id for item in snapshot] == ["alpha", "gamma"]
    assert snapshot[0] is not first[0]
    assert client.last_source == CACHED_SNAPSHOT_SOURCE
    assert client.last_reason == (
        "resolve egress request timed out; search fallback egress request timed out"
    )
    assert len(outage.calls) == 3


def test_timeout_without_any_live_success_for_query_fails_closed(monkeypatch):
    _go_online(monkeypatch)
    outage = _Outage()
    client = _client(outage)
    client.resolve("summarize filings")

    outage.down = True
    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")
    assert client.last_source == "unavailable"


def test_non_timeout_failure_never_serves_snapshot(monkeypatch):
    _go_online(monkeypatch)
    clock = _Clock()
    state = {"fail": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return _resolve_server_error(request)
        return httpx.Response(200, request=request, json=_resolve_payload())

    client = _client(handler, clock=clock)
    client.resolve("summarize filings")
    state["fail"] = True
    clock.advance(RESOLVE_CACHE_TTL_SECONDS)
    with pytest.raises(IntelUnavailable):
        client.resolve("summarize filings")
    assert client.last_source == "unavailable"
    assert client.last_reason == "http status 500"
