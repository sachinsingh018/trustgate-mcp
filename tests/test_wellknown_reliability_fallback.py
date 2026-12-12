"""Regression: search rows carry no reliability30d, so every resolved candidate scored trust 0.0.

Wellknown's search endpoint returns `signals.availability` and `claimVerified`; the full 30 day
`reliability30d` block lives on the detail record under `observed`. Both shapes must be read.
"""
from __future__ import annotations

import httpx
import pytest

from core.egress import EgressProxy
from core.vault import SecretVault
from intel.wellknown import STATUS_LOOKUP_TIMEOUT_SECONDS, WellknownClient, _map_candidate

_ORIGIN = "https://wellknown.test"
_RESOLVE_PATH = "/api/v1/resolve"
_LIVE_PROXY = {"availability": 1, "lexical": 1}


def _row(**extra: object) -> dict:
    return {"id": "ag_1", "handle": "h", "name": "n", "status": "live", **extra}


def test_search_row_falls_back_to_availability_signal() -> None:
    candidate = _map_candidate(_row(signals={"availability": 1, "lexical": 0.5}))
    assert candidate is not None
    assert candidate.reliability_30d == 1.0


def test_detail_record_reads_observed_reliability_block() -> None:
    candidate = _map_candidate(_row(observed={"reliability30d": {"successRate": 0.8, "p50Ms": 40}}))
    assert candidate is not None
    assert candidate.reliability_30d == 0.8
    assert candidate.p50_latency_ms == 40


def test_explicit_reliability_beats_the_signal_fallback() -> None:
    candidate = _map_candidate(_row(reliability30d=0.5, signals={"availability": 1}))
    assert candidate is not None
    assert candidate.reliability_30d == 0.5


def test_no_data_still_fails_closed_to_zero() -> None:
    candidate = _map_candidate(_row())
    assert candidate is not None
    assert candidate.reliability_30d == 0.0


def _live_client(monkeypatch: pytest.MonkeyPatch, handler: object) -> WellknownClient:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")
    vault = SecretVault(env={"WELLKNOWN_API_KEY": "wk_live_" + "0" * 32})
    vault.register("wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=[_ORIGIN])
    egress = EgressProxy(
        vault, resolver=lambda host: ["93.184.216.34"], transport=httpx.MockTransport(handler)
    )
    return WellknownClient(base_url=f"{_ORIGIN}/api/v1", egress=egress)


def _search_row(agent_id: str) -> dict:
    return {"id": agent_id, "handle": agent_id, "name": agent_id, "status": "live", "signals": _LIVE_PROXY}


def _status(agent_id: str, rate: float, p50: float) -> dict:
    return {"id": agent_id, "handle": agent_id, "status": "live", "reliability": {"successRate": rate, "p50Ms": p50}}


def test_resolve_replaces_the_proxy_with_each_measured_rate(monkeypatch: pytest.MonkeyPatch) -> None:
    measured = {"ag_fast": (1.0, 120.0), "ag_flaky": (0.5, 613.0)}
    timeouts: dict[str, float] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == _RESOLVE_PATH:
            return httpx.Response(200, json={"candidates": [_search_row("ag_fast"), _search_row("ag_flaky")]})
        agent_id = request.url.path.split("/")[-2]
        timeouts[agent_id] = request.extensions["timeout"]["read"]
        return httpx.Response(200, json=_status(agent_id, *measured[agent_id]))

    results = _live_client(monkeypatch, handler).resolve("weather")

    assert [(item.id, item.reliability_30d, item.p50_latency_ms) for item in results] == [
        ("ag_fast", 1.0, 120.0),
        ("ag_flaky", 0.5, 613.0),
    ]
    assert timeouts == {"ag_fast": STATUS_LOOKUP_TIMEOUT_SECONDS, "ag_flaky": STATUS_LOOKUP_TIMEOUT_SECONDS}


@pytest.mark.parametrize(
    "status_response",
    [
        httpx.Response(500, json={"error": "internal"}),
        httpx.Response(200, json=_status("ag_someone_else", 0.2, 10.0)),
        httpx.Response(200, json={"id": "ag_fast", "handle": "ag_fast", "status": "live"}),
        httpx.Response(200, content=b"not json"),
    ],
    ids=["http-error", "id-mismatch", "no-measured-rate", "bad-json"],
)
def test_failed_status_lookup_keeps_the_proxy_and_still_resolves(
    monkeypatch: pytest.MonkeyPatch, status_response: httpx.Response
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == _RESOLVE_PATH:
            return httpx.Response(200, json={"candidates": [_search_row("ag_fast")]})
        return status_response

    client = _live_client(monkeypatch, handler)
    results = client.resolve("weather")

    assert [(item.id, item.reliability_30d) for item in results] == [("ag_fast", 1.0)]
    assert client.last_source == "live"


def test_rows_with_a_measured_rate_and_unsafe_ids_trigger_no_status_lookup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        rows = [
            {**_search_row("ag_measured"), "reliability30d": 0.9},
            _search_row("../../receipts"),
        ]
        return httpx.Response(200, json={"candidates": rows})

    results = _live_client(monkeypatch, handler).resolve("weather")

    assert paths == [_RESOLVE_PATH]
    assert [(item.id, item.reliability_30d) for item in results] == [
        ("ag_measured", 0.9),
        ("../../receipts", 1.0),
    ]
