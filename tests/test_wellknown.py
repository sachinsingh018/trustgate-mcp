"""Tests for the Wellknown client: egress routing, live parsing, and fail-closed paths."""

from __future__ import annotations

import json
import logging
import threading

import httpx
import pytest

from core.egress import EgressProxy
from core.vault import SecretVault
from intel.errors import IntelUnavailable
from intel.wellknown import DEFAULT_TIMEOUT_SECONDS, WellknownClient

_PINNED_IP = "93.184.216.34"
_ORIGIN = "https://wellknown.test"
_BASE_URL = f"{_ORIGIN}/api/v1"


def _fake_key(prefix: str = "wk_live_") -> str:
    return prefix + "0" * 32


def _go_online(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")


def _no_call_handler(calls: list[httpx.Request]) -> object:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise AssertionError("unexpected network call")

    return handler


def _make_egress(
    handler: object, *, key: str | None = None, origin: str = _ORIGIN
) -> EgressProxy:
    secret = _fake_key() if key is None else key
    vault = SecretVault(env={"WELLKNOWN_API_KEY": secret})
    vault.register("wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=[origin])
    return EgressProxy(
        vault,
        resolver=lambda host: [_PINNED_IP],
        transport=httpx.MockTransport(handler),
        timeout=DEFAULT_TIMEOUT_SECONDS,
    )


def _client(handler: object, **kwargs: object) -> WellknownClient:
    return WellknownClient(base_url=_BASE_URL, egress=_make_egress(handler), **kwargs)


def _live_candidates() -> dict[str, object]:
    return {
        "need": "summarize filings",
        "candidates": [
            {
                "id": "alpha",
                "handle": "alpha",
                "name": "Alpha Filings",
                "kind": "mcp",
                "status": "live",
                "claimVerified": True,
                "primaryEndpointUrl": "https://alpha.example/mcp",
                "packageFacts": {"ecosystem": "npm", "name": "alpha", "version": "1.0.0"},
                "score": 0.91,
            },
            {
                "id": "beta",
                "handle": "beta",
                "name": "Beta Filings",
                "status": "dead",
                "primaryEndpointUrl": "https://beta.example/mcp",
                "packageFacts": None,
            },
            {
                "id": "gamma",
                "handle": "gamma",
                "name": "Gamma Filings",
                "status": "live",
                "claimVerified": False,
                "primaryEndpointUrl": "https://gamma.example/mcp",
                "packageFacts": None,
            },
        ],
        "total": 3,
        "tookMs": 12,
    }


def _failing_handler(kind: str, calls: list[httpx.Request]) -> object:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if kind == "network":
            raise httpx.ConnectError("connection refused", request=request)
        if kind == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        if kind == "http":
            return httpx.Response(500, request=request, json={"error": "internal"})
        if kind == "malformed":
            return httpx.Response(200, request=request, content=b"<html>not json</html>")
        return httpx.Response(200, request=request, json={"unexpected": []})

    return handler


# Live resolve

def test_wellknown_live_resolve_uses_pinned_egress_and_live_shape(monkeypatch):
    _go_online(monkeypatch)
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/status"):
            # Reliability lookups for rows without a measured rate; covered in
            # tests/test_wellknown_reliability_fallback.py.
            return httpx.Response(404, request=request)
        captured["method"] = request.method
        captured["ip"] = request.url.host
        captured["host"] = request.headers.get("host")
        captured["path"] = request.url.path
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, request=request, json=_live_candidates())

    client = _client(handler, api_key=None)
    results = client.resolve("summarize filings")

    assert client.last_source == "live"
    assert client.last_reason is None
    assert captured == {
        "method": "POST",
        "ip": _PINNED_IP,
        "host": "wellknown.test",
        "path": "/api/v1/resolve",
        "auth": f"Bearer {_fake_key()}",
        "body": {"need": "summarize filings", "limit": 5, "requireLive": True},
    }
    assert [item.id for item in results] == ["alpha", "gamma"]
    assert all(item.status == "live" for item in results)
    assert results[0].endpoint_url == "https://alpha.example/mcp"
    assert results[0].claim_verified is True
    assert results[0].package is not None
    assert results[0].package.name == "alpha"
    assert results[1].package is None


def test_wellknown_live_resolve_preserves_wellknown_candidate_order(monkeypatch):
    _go_online(monkeypatch)
    payload = {
        "candidates": [
            {"id": "gamma", "status": "live", "reliability30d": 0.80},
            {"id": "alpha", "status": "live", "reliability30d": 0.70},
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json=payload)

    results = _client(handler).resolve("summarize filings")

    assert [item.id for item in results] == ["gamma", "alpha"]


def test_wellknown_live_resolve_without_require_live_keeps_dead_servers(monkeypatch):
    _go_online(monkeypatch)
    bodies: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, request=request, json=_live_candidates())

    results = _client(handler).resolve("summarize filings", require_live=False)

    assert [item.id for item in results] == ["alpha", "beta", "gamma"]
    assert bodies[0]["requireLive"] is False


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        pytest.param("network", "egress request failed", id="network"),
        pytest.param(
            "timeout",
            "resolve egress request timed out; search fallback egress request timed out",
            id="timeout",
        ),
        pytest.param("http", "http status 500", id="http-500"),
        pytest.param("malformed", "invalid response payload", id="malformed-json"),
        pytest.param("shape", "invalid response payload", id="missing-candidates"),
    ],
)
def test_wellknown_online_resolve_failure_never_uses_fixture(monkeypatch, kind, reason):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = _client(_failing_handler(kind, calls))

    with pytest.raises(IntelUnavailable):
        client.resolve("sec-filing-analyzer")

    # A resolve timeout is retried once as a live search before failing closed.
    assert len(calls) == (2 if kind == "timeout" else 1)
    if kind == "timeout":
        assert [call.method for call in calls] == ["POST", "GET"]
        assert calls[1].url.path == "/api/v1/search"
    assert client.last_source == "unavailable"
    assert client.last_reason == reason
    assert _fake_key() not in (client.last_reason or "")


def test_wellknown_live_resolve_rejects_unmappable_candidates(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={"candidates": ["not-a-record"]})

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")
    assert client.last_source == "unavailable"
    assert client.last_reason == "invalid response payload"


def test_wellknown_fallback_reason_logging_is_secret_free(monkeypatch, caplog):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = _client(_failing_handler("network", calls))

    with caplog.at_level(logging.WARNING, logger="intel.wellknown"):
        with pytest.raises(IntelUnavailable):
            client.resolve("weather alerts")

    assert "failing closed" in caplog.text
    assert _fake_key() not in caplog.text
    assert _PINNED_IP not in caplog.text


# Live status and history

def test_wellknown_live_status_parses_endpoints_reliability_and_events(monkeypatch):
    _go_online(monkeypatch)
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            request=request,
            json={
                "id": "sec-filing-analyzer",
                "handle": "sec-filing-analyzer",
                "status": "live",
                "reliability": {
                    "windowDays": 30,
                    "probes": 100,
                    "okCount": 97,
                    "successRate": 97,
                    "p50Ms": 210,
                },
                "endpoints": [
                    {"id": "ep-1", "url": "https://alpha.example/mcp", "type": "mcp"},
                ],
                "recentEvents": [{"id": "evt-1", "kind": "tool_surface_changed"}],
                "toolSurface": {
                    "tools": [
                        {
                            "name": "get_10k_summary",
                            "description": "Summarize the latest 10-K.",
                            "inputSchema": {
                                "properties": {"ticker": {"type": "string"}, "fiscal_year": {}}
                            },
                        }
                    ]
                },
            },
        )

    candidate = _client(handler).get_candidate("sec-filing-analyzer")

    assert captured == {
        "method": "GET",
        "path": "/api/v1/agents/sec-filing-analyzer/status",
        "auth": f"Bearer {_fake_key()}",
    }
    assert candidate is not None
    assert candidate.id == "sec-filing-analyzer"
    assert candidate.name == "sec-filing-analyzer"
    assert candidate.status == "live"
    assert candidate.endpoint_url == "https://alpha.example/mcp"
    assert candidate.reliability_30d == 0.97
    assert candidate.p50_latency_ms == 210.0
    assert candidate.history_events == ["tool_surface_changed"]
    assert [tool.name for tool in candidate.tools] == ["get_10k_summary"]
    assert candidate.tools[0].input_schema_keys == ["ticker", "fiscal_year"]


def test_wellknown_live_status_keeps_ratio_success_rate(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                "id": "sec-filing-analyzer",
                "handle": "sec-filing-analyzer",
                "status": "live",
                "reliability": {"successRate": 0.94, "p50Ms": 180.5},
            },
        )

    candidate = _client(handler).get_candidate("sec-filing-analyzer")

    assert candidate is not None
    assert candidate.reliability_30d == 0.94
    assert candidate.p50_latency_ms == 180.5


def test_wellknown_live_status_404_returns_none(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, request=request, json={"error": "not found"})

    client = _client(handler)

    assert client.get_candidate("sec-filing-analyzer") is None
    assert client.last_source == "live"
    assert client.last_reason == "agent not found"


def test_wellknown_live_status_rejects_mismatched_id(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={"id": "someone-else", "handle": "someone-else", "status": "live"},
        )

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.get_candidate("sec-filing-analyzer")
    assert client.last_source == "unavailable"
    assert client.last_reason == "invalid response payload"


def test_wellknown_live_status_accepts_handle_match(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                "id": "6f1c2a34-0000-4000-8000-000000000001",
                "handle": "sec-filing-analyzer",
                "status": "live",
            },
        )

    candidate = _client(handler).get_candidate("sec-filing-analyzer")

    assert candidate is not None
    assert candidate.handle == "sec-filing-analyzer"
    assert candidate.status == "live"


def test_wellknown_online_status_failure_never_uses_fixture(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = _client(_failing_handler("http", calls))

    with pytest.raises(IntelUnavailable):
        client.get_candidate("sec-filing-analyzer")

    assert len(calls) == 1
    assert client.last_source == "unavailable"
    assert client.last_reason == "http status 500"


def test_wellknown_live_history_parses_and_dedupes_kinds(monkeypatch):
    _go_online(monkeypatch)
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        return httpx.Response(
            200,
            request=request,
            json={
                "id": "sec-filing-analyzer",
                "handle": "sec-filing-analyzer",
                "kinds": ["tool_surface_changed", "ownership_contested"],
                "count": 3,
                "events": [
                    {"id": "evt-1", "kind": "tool_surface_changed"},
                    {"id": "evt-2", "kind": "ownership_contested"},
                    {"id": "evt-3", "kind": "tool_surface_changed"},
                ],
            },
        )

    client = _client(handler)

    assert client.get_history("sec-filing-analyzer") == [
        "tool_surface_changed",
        "ownership_contested",
    ]
    assert captured == {
        "method": "GET",
        "path": "/api/v1/agents/sec-filing-analyzer/history",
    }


def test_wellknown_live_history_uses_kinds_when_events_are_empty(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={"id": "sec-filing-analyzer", "kinds": ["ownership_contested"], "events": []},
        )

    assert _client(handler).get_history("sec-filing-analyzer") == ["ownership_contested"]


def test_wellknown_live_history_404_returns_empty(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, request=request, json={"error": "not found"})

    client = _client(handler)

    assert client.get_history("sec-filing-analyzer") == []
    assert client.last_source == "live"


def test_wellknown_live_history_rejects_mismatched_envelope_id(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={"id": "someone-else", "events": [{"kind": "tool_surface_changed"}]},
        )

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.get_history("sec-filing-analyzer")
    assert client.last_source == "unavailable"
    assert client.last_reason == "invalid response payload"


def test_wellknown_live_history_accepts_handle_match(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                "id": "6f1c2a34-0000-4000-8000-000000000001",
                "handle": "sec-filing-analyzer",
                "events": [{"kind": "tool_surface_changed"}],
            },
        )

    assert _client(handler).get_history("sec-filing-analyzer") == ["tool_surface_changed"]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"id": "sec-filing-analyzer", "events": None}, id="null-events"),
        pytest.param({"id": "sec-filing-analyzer", "events": {}}, id="object-events"),
        pytest.param({"id": "sec-filing-analyzer", "kinds": None}, id="null-kinds"),
        pytest.param("ok", id="string-payload"),
        pytest.param(7, id="number-payload"),
    ],
)
def test_wellknown_live_history_rejects_invalid_payloads(monkeypatch, payload):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json=payload)

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.get_history("sec-filing-analyzer")
    assert client.last_source == "unavailable"
    assert client.last_reason == "invalid response payload"


def test_wellknown_live_history_accepts_bare_event_list(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json=[{"kind": "tool_surface_changed"}, {"kind": "tool_surface_changed"}],
        )

    client = _client(handler)
    assert client.get_history("sec-filing-analyzer") == ["tool_surface_changed"]
    assert client.last_source == "live"


def test_wellknown_live_history_rejects_missing_event_container(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json={"id": "sec-filing-analyzer"})

    client = _client(handler)
    with pytest.raises(IntelUnavailable):
        client.get_history("sec-filing-analyzer")
    assert client.last_source == "unavailable"
    assert client.last_reason == "invalid response payload"


def test_wellknown_online_history_failure_never_uses_fixture(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = _client(_failing_handler("http", calls))

    with pytest.raises(IntelUnavailable):
        client.get_history("sec-filing-lookalike")

    assert len(calls) == 1
    assert client.last_source == "unavailable"


# Online configuration is fail closed

def test_wellknown_online_without_key_fails_closed_without_network(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url=_BASE_URL,
        api_key="",
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )

    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")
    assert client.last_source == "unavailable"
    assert client.last_reason == "wellknown api key is not configured"

    with pytest.raises(IntelUnavailable):
        client.get_candidate("sec-filing-analyzer")
    with pytest.raises(IntelUnavailable):
        client.get_history("sec-filing-analyzer")

    assert client.submit_receipt({"id": "receipt-1"}) is None
    assert calls == []


def test_wellknown_private_base_url_fails_closed_before_dns(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url="https://127.0.0.1/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )

    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")

    assert calls == []
    assert client.last_source == "unavailable"
    assert client.last_reason == "ssrf policy blocked RULE_SSRF_PRIVATE_OR_LOOPBACK"


def test_wellknown_injected_egress_without_bound_secret_fails_closed(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    vault = SecretVault(env={})
    egress = EgressProxy(
        vault,
        resolver=lambda host: [_PINNED_IP],
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )
    client = WellknownClient(base_url=_BASE_URL, egress=egress)

    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")

    assert calls == []
    assert client.last_source == "unavailable"
    assert client.last_reason == "egress request failed"


def test_wellknown_env_key_uses_configured_origin(monkeypatch):
    _go_online(monkeypatch)
    key = _fake_key()
    monkeypatch.setenv("WELLKNOWN_API_KEY", key)
    monkeypatch.setenv("WELLKNOWN_BASE_URL", _BASE_URL)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == _PINNED_IP
        assert request.headers.get("host") == "wellknown.test"
        assert request.headers.get("authorization") == f"Bearer {key}"
        return httpx.Response(200, request=request, json=_live_candidates())

    client = WellknownClient(
        transport=httpx.MockTransport(handler),
        resolver=lambda host: [_PINNED_IP],
    )

    assert [item.id for item in client.resolve("summarize filings")] == ["alpha", "gamma"]
    assert not hasattr(client, "_api_key")
    assert not hasattr(client, "_transport")
    assert not hasattr(client, "_resolver")


def test_wellknown_env_key_never_rebinds_to_arbitrary_base_url(monkeypatch):
    _go_online(monkeypatch)
    monkeypatch.setenv("WELLKNOWN_API_KEY", _fake_key())
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url="https://evil.example/api/v1",
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )

    with pytest.raises(IntelUnavailable):
        client.resolve("weather alerts")

    assert calls == []
    assert client.last_source == "unavailable"
    assert client.last_reason == "wellknown secret is not bound to this base url"


def test_wellknown_internal_egress_pins_requests_with_default_timeout(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == _PINNED_IP
        assert request.headers.get("host") == "wellknown.test"
        return httpx.Response(200, request=request, json=_live_candidates())

    client = WellknownClient(
        base_url=_BASE_URL,
        api_key=_fake_key(),
        transport=httpx.MockTransport(handler),
        resolver=lambda host: [_PINNED_IP],
    )

    assert client.timeout == DEFAULT_TIMEOUT_SECONDS == 15.0
    assert [item.id for item in client.resolve("summarize filings")] == ["alpha", "gamma"]


# Thread-local provenance

def test_wellknown_last_source_is_thread_local(monkeypatch):
    _go_online(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json=_live_candidates())

    client = _client(handler)
    client.resolve("summarize filings")
    assert client.last_source == "live"

    observed: dict[str, str | None] = {}

    def worker() -> None:
        observed["source"] = client.last_source
        observed["reason"] = client.last_reason

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()

    assert observed == {"source": "unknown", "reason": None}
    assert client.last_source == "live"


# Receipts

def test_wellknown_submit_receipt_parses_live_receipt_id(monkeypatch):
    _go_online(monkeypatch)
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["path"] = request.url.path
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200, request=request, json={"receipt": {"id": "wk_receipt_0001"}}
        )

    client = _client(handler)

    assert client.submit_receipt({"inputHash": "a", "outputHash": "b"}) == "wk_receipt_0001"
    assert client.last_source == "live"
    assert captured["method"] == "POST"
    assert captured["path"] == "/api/v1/receipts"


def test_wellknown_submit_receipt_failure_returns_none_without_fixture(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = _client(_failing_handler("http", calls))

    assert client.submit_receipt({"id": "receipt-1"}) is None
    assert len(calls) == 1
    assert client.last_source == "unavailable"
    assert client.last_reason == "http status 500"


def test_wellknown_submit_receipt_returns_none_offline():
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url=_BASE_URL,
        api_key=_fake_key(),
        transport=httpx.MockTransport(_no_call_handler(calls)),
        offline=True,
    )

    assert client.submit_receipt({"id": "receipt-1"}) is None
    assert calls == []


def test_wellknown_submit_receipt_returns_none_without_key(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url=_BASE_URL,
        api_key="",
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )

    assert client.submit_receipt({"id": "receipt-1"}) is None
    assert calls == []


# Offline fixture

def test_wellknown_offline_uses_fixture_without_network():
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url=_BASE_URL,
        api_key=_fake_key(),
        transport=httpx.MockTransport(_no_call_handler(calls)),
        offline=True,
    )

    results = client.resolve("weather alerts")

    assert calls == []
    assert client.last_source == "fixture"
    assert client.last_reason == "offline mode"
    assert results
    assert all(item.status == "live" for item in results)


def test_wellknown_offline_candidate_and_history_come_from_fixture():
    client = WellknownClient(api_key=_fake_key(), offline=True)

    candidate = client.get_candidate("sec-filing-lookalike")
    history = client.get_history("sec-filing-lookalike")

    assert candidate is not None
    assert candidate.id == "sec-filing-lookalike"
    assert history == ["tool_surface_changed"]
    assert client.get_candidate("does-not-exist") is None
    assert client.get_history("does-not-exist") == []


def test_wellknown_fixture_require_live_filters_dead_servers():
    client = WellknownClient(api_key=_fake_key(), offline=True)

    live_only = client.resolve("market data feed", limit=20)
    assert all(item.status == "live" for item in live_only)
    assert "legacy-market-data-feed" not in [item.id for item in live_only]

    with_dead = client.resolve("market data feed", limit=20, require_live=False)
    assert "legacy-market-data-feed" in [item.id for item in with_dead]


def test_wellknown_fixture_ranking_by_reliability():
    client = WellknownClient(api_key=_fake_key(), offline=True)
    results = client.resolve("zzz-no-match", limit=20, require_live=False)

    assert len(results) == 13
    reliabilities = [item.reliability_30d for item in results]
    assert reliabilities == sorted(reliabilities, reverse=True)
    assert results[0].id == "sec-filing-analyzer"
    assert results[-1].id == "legacy-market-data-feed"


@pytest.mark.parametrize("bad_id", ["../x", "a/b", "bad id"])
def test_wellknown_invalid_agent_id_raises(bad_id):
    client = WellknownClient(offline=True)
    with pytest.raises(ValueError):
        client.get_candidate(bad_id)
    with pytest.raises(ValueError):
        client.get_history(bad_id)
