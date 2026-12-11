"""Tests for intel clients: wellknown, osv, kev, shodan, virustotal, aggregator."""

from __future__ import annotations

import json
import os
import time

import httpx
import pytest

from core.models import OsvCve, PackageFacts, ThreatIntelFacts, WellknownFacts
from intel.aggregator import ThreatIntelService
from intel.errors import IntelUnavailable
from intel.kev import KevCatalog
from intel.osv import OsvClient
from intel.shodan import ShodanInternetDB, ShodanResult
from intel.virustotal import VirusTotalClient
from intel.wellknown import WellknownClient


def _fake_key(prefix: str = "wk_live_") -> str:
    return prefix + "0" * 32


def _go_online(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGATE_OFFLINE", "0")


def _no_call_handler(calls: list[httpx.Request]) -> object:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise AssertionError("unexpected network call")

    return handler


# Wellknown

def test_wellknown_live_resolve_sends_require_live_and_bearer(monkeypatch):
    _go_online(monkeypatch)
    key = _fake_key()
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            request=request,
            json={
                "results": [
                    {"id": "alpha", "status": "live", "reliability30d": 0.70, "p50LatencyMs": 100},
                    {"id": "beta", "status": "dead", "reliability30d": 0.99},
                    {"id": "gamma", "status": "live", "reliability30d": 0.80, "p50LatencyMs": 200},
                ]
            },
        )

    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=key,
        transport=httpx.MockTransport(handler),
    )
    results = client.resolve("summarize filings")

    assert client.last_source == "live"
    assert captured == {
        "method": "POST",
        "url": "https://wellknown.test/api/v1/resolve",
        "auth": f"Bearer {key}",
        "body": {"need": "summarize filings", "limit": 5, "requireLive": True},
    }
    assert [item.id for item in results] == ["gamma", "alpha"]
    assert all(item.status == "live" for item in results)


def test_wellknown_live_resolve_without_require_live_keeps_dead_servers(monkeypatch):
    _go_online(monkeypatch)
    bodies: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(
            200,
            request=request,
            json={
                "results": [
                    {"id": "alpha", "status": "live", "reliability30d": 0.70},
                    {"id": "beta", "status": "dead", "reliability30d": 0.99},
                    {"id": "gamma", "status": "live", "reliability30d": 0.80},
                ]
            },
        )

    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(handler),
    )
    results = client.resolve("summarize filings", require_live=False)

    assert [item.id for item in results] == ["beta", "gamma", "alpha"]
    assert bodies[0]["requireLive"] is False


def test_wellknown_falls_back_to_fixture_on_network_error(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("connection refused", request=request)

    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(handler),
    )
    results = client.resolve("weather alerts")

    assert len(calls) == 1
    assert client.last_source == "fixture"
    assert results
    assert results[0].id == "nws-weather-alerts"
    assert all(item.status == "live" for item in results)


def test_wellknown_falls_back_to_fixture_on_http_500(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(500, request=request, json={"error": "internal"})

    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(handler),
    )
    results = client.resolve("weather alerts")

    assert len(calls) == 1
    assert client.last_source == "fixture"
    assert results
    assert all(item.status == "live" for item in results)


def test_wellknown_falls_back_to_fixture_on_malformed_json(monkeypatch):
    _go_online(monkeypatch)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, request=request, content=b"<html>not json</html>")

    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(handler),
    )
    results = client.resolve("weather alerts")

    assert len(calls) == 1
    assert client.last_source == "fixture"
    assert results
    assert all(item.status == "live" for item in results)


def test_wellknown_offline_uses_fixture_without_network():
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
        api_key=_fake_key(),
        transport=httpx.MockTransport(_no_call_handler(calls)),
        offline=True,
    )
    results = client.resolve("weather alerts")

    assert calls == []
    assert client.last_source == "fixture"
    assert results
    assert all(item.status == "live" for item in results)


def test_wellknown_fixture_require_live_filters_dead_servers():
    client = WellknownClient(api_key=_fake_key())

    live_only = client.resolve("market data feed", limit=20)
    assert all(item.status == "live" for item in live_only)
    assert "legacy-market-data-feed" not in [item.id for item in live_only]

    with_dead = client.resolve("market data feed", limit=20, require_live=False)
    assert "legacy-market-data-feed" in [item.id for item in with_dead]


def test_wellknown_fixture_ranking_by_reliability():
    client = WellknownClient(api_key=_fake_key())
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


def test_wellknown_submit_receipt_returns_none_offline():
    calls: list[httpx.Request] = []
    client = WellknownClient(
        base_url="https://wellknown.test/api/v1",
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
        base_url="https://wellknown.test/api/v1",
        api_key="",
        transport=httpx.MockTransport(_no_call_handler(calls)),
    )
    assert client.submit_receipt({"id": "receipt-1"}) is None
    assert calls == []


# OSV

def test_osv_request_body_maps_pypi_ecosystem():
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, request=request, json={"vulns": []})

    client = OsvClient(transport=httpx.MockTransport(handler))
    assert client.query("pypi", "django", "4.2.0") == []

    assert captured == {
        "method": "POST",
        "url": "https://api.osv.dev/v1/query",
        "body": {"package": {"name": "django", "ecosystem": "PyPI"}, "version": "4.2.0"},
    }


def test_osv_chooses_cve_alias_and_maps_severity():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            request=request,
            json={
                "vulns": [
                    {
                        "id": "GHSA-aaaa-bbbb",
                        "aliases": ["OSV-OTHER", "CVE-2025-0001"],
                        "database_specific": {"severity": "high"},
                    },
                    {"id": "OSV-2024-0002", "database_specific": {"cvss": "9.8"}},
                    {
                        "id": "OSV-2024-0003",
                        "severity": [
                            {
                                "type": "CVSS_V3",
                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        ],
                    },
                ]
            },
        )

    client = OsvClient(transport=httpx.MockTransport(handler))
    cves = client.query("npm", "some-package", "1.0.0")

    assert [cve.id for cve in cves] == ["CVE-2025-0001", "OSV-2024-0002", "OSV-2024-0003"]
    assert [cve.severity for cve in cves] == ["HIGH", "CRITICAL", "CRITICAL"]
    assert all(cve.patched is False for cve in cves)


def test_osv_http_error_raises_intelunavailable():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request, json={"error": "unavailable"})

    client = OsvClient(transport=httpx.MockTransport(handler))
    with pytest.raises(IntelUnavailable):
        client.query("pypi", "django", "4.2.0")


# KEV

def test_kev_seed_loads_offline(tmp_path):
    catalog = KevCatalog(cache_path=tmp_path / "kev_cache.json")
    catalog.load()

    assert catalog.loaded is True
    assert catalog.source == "seed"
    assert catalog.count > 0
    assert catalog.contains("CVE-2025-55182")


def test_kev_fresh_cache_preferred_without_network(monkeypatch, tmp_path):
    _go_online(monkeypatch)
    cache_path = tmp_path / "kev_cache.json"
    cache_path.write_text(
        json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001"}]}), encoding="utf-8"
    )
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200, request=request, json={"vulnerabilities": [{"cveID": "CVE-2099-9999"}]}
        )

    catalog = KevCatalog(cache_path=cache_path, transport=httpx.MockTransport(handler))
    catalog.load()

    assert calls == []
    assert catalog.source == "cache"
    assert catalog.count == 1
    assert catalog.contains("CVE-2099-0001")
    assert catalog.contains("CVE-2099-9999") is False


def test_kev_stale_cache_used_when_network_fails(monkeypatch, tmp_path):
    _go_online(monkeypatch)
    cache_path = tmp_path / "kev_cache.json"
    cache_path.write_text(
        json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-0001"}]}), encoding="utf-8"
    )
    stale = time.time() - 25 * 60 * 60
    os.utime(cache_path, (stale, stale))
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("down", request=request)

    catalog = KevCatalog(cache_path=cache_path, transport=httpx.MockTransport(handler))
    catalog.load()

    assert len(calls) == 1
    assert catalog.source == "cache"
    assert catalog.contains("CVE-2099-0001")
    assert catalog.contains("CVE-2025-55182") is False


def test_kev_network_success_writes_cache(monkeypatch, tmp_path):
    _go_online(monkeypatch)
    cache_path = tmp_path / "kev_cache.json"
    feed = {"vulnerabilities": [{"cveID": "CVE-2030-1111"}, {"cveID": "CVE-2030-2222"}]}
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, request=request, json=feed)

    catalog = KevCatalog(cache_path=cache_path, transport=httpx.MockTransport(handler))
    catalog.load()

    assert len(calls) == 1
    assert catalog.source == "network"
    assert catalog.count == 2
    assert catalog.contains("CVE-2030-1111")
    assert cache_path.exists()
    written = json.loads(cache_path.read_text(encoding="utf-8"))
    assert [item["cveID"] for item in written["vulnerabilities"]] == [
        "CVE-2030-1111",
        "CVE-2030-2222",
    ]


# Shodan

def test_shodan_404_returns_empty_result():
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://internetdb.shodan.io/93.184.216.34"
        return httpx.Response(404, request=request, json={"detail": "no information available"})

    result = ShodanInternetDB(transport=httpx.MockTransport(handler)).lookup("93.184.216.34")

    assert result == ShodanResult(ip="93.184.216.34")


def test_shodan_500_raises_intelunavailable():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, request=request, json={"error": "internal"})

    client = ShodanInternetDB(transport=httpx.MockTransport(handler))
    with pytest.raises(IntelUnavailable):
        client.lookup("93.184.216.34")


@pytest.mark.parametrize(
    "ip",
    [
        "10.1.2.3",
        "172.16.5.5",
        "192.168.1.20",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fe80::1",
        "100.100.100.200",
    ],
)
def test_shodan_blocked_ips_make_no_request(ip):
    calls: list[httpx.Request] = []
    client = ShodanInternetDB(transport=httpx.MockTransport(_no_call_handler(calls)))

    result = client.lookup(ip)

    assert calls == []
    assert result.ports == []
    assert result.cves == []
    assert result.tags == []
    assert result.hostnames == []


@pytest.mark.parametrize("bad_ip", ["not-an-ip", "999.999.999.999", ""])
def test_shodan_invalid_ip_rejected(bad_ip):
    calls: list[httpx.Request] = []
    client = ShodanInternetDB(transport=httpx.MockTransport(_no_call_handler(calls)))

    with pytest.raises(IntelUnavailable):
        client.lookup(bad_ip)
    assert calls == []


# VirusTotal

def test_virustotal_disabled_returns_none_without_request():
    calls: list[httpx.Request] = []
    client = VirusTotalClient(api_key="", transport=httpx.MockTransport(_no_call_handler(calls)))

    assert client.enabled is False
    assert client.domain_reputation("example.com") is None
    assert calls == []


def test_virustotal_enabled_sends_apikey_and_parses_stats():
    key = _fake_key("vt_live_")
    seen: dict[str, str | None] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["apikey"] = request.headers.get("x-apikey")
        seen["url"] = str(request.url)
        return httpx.Response(
            200,
            request=request,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 2,
                            "suspicious": 1,
                            "harmless": 70,
                        }
                    }
                }
            },
        )

    client = VirusTotalClient(api_key=key, transport=httpx.MockTransport(handler))
    verdict = client.domain_reputation("example.com")

    assert client.enabled is True
    assert seen["apikey"] == key
    assert seen["url"] == "https://www.virustotal.com/api/v3/domains/example.com"
    assert verdict is not None
    assert verdict.domain == "example.com"
    assert verdict.malicious == 2
    assert verdict.suspicious == 1
    assert verdict.harmless == 70


def test_virustotal_rate_limit_returns_none_on_fifth_call():
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            request=request,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 12}
                    }
                }
            },
        )

    client = VirusTotalClient(api_key=_fake_key("vt_live_"), transport=httpx.MockTransport(handler))
    results = [client.domain_reputation("example.com") for _ in range(5)]

    assert all(result is not None for result in results[:4])
    assert results[4] is None
    assert len(calls) == 4


# Aggregator

class _FakeOsv:
    def __init__(self, cves: list[OsvCve] | None = None, error: Exception | None = None) -> None:
        self.cves = list(cves or [])
        self.error = error
        self.calls: list[tuple[str, str, str]] = []

    def query(self, ecosystem: str, name: str, version: str) -> list[OsvCve]:
        self.calls.append((ecosystem, name, version))
        if self.error is not None:
            raise self.error
        return list(self.cves)


class _FakeKev:
    def __init__(self, known: set[str]) -> None:
        self.known = set(known)
        self.calls: list[str] = []

    def contains(self, cve_id: str) -> bool:
        self.calls.append(cve_id)
        return cve_id in self.known


class _FakeShodan:
    def __init__(self, result: ShodanResult | None = None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.calls: list[str] = []

    def lookup(self, ip: str) -> ShodanResult:
        self.calls.append(ip)
        if self.error is not None:
            raise self.error
        return self.result if self.result is not None else ShodanResult(ip=ip)


class _FakeVt:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[str] = []

    def domain_reputation(self, domain: str):
        self.calls.append(domain)
        if self.error is not None:
            raise self.error
        return None


def test_aggregator_package_reports_kev_hits(monkeypatch):
    _go_online(monkeypatch)
    osv = _FakeOsv(
        [
            OsvCve(id="CVE-2025-55182", severity="CRITICAL"),
            OsvCve(id="CVE-2019-0001", severity="LOW"),
        ]
    )
    kev = _FakeKev({"CVE-2025-55182"})
    shodan = _FakeShodan()
    service = ThreatIntelService(osv, kev, shodan)
    facts = WellknownFacts(
        server_id="pkg-server",
        status="live",
        package=PackageFacts(ecosystem="pypi", name="demo-pkg", version="1.0.0"),
    )

    report = service.gather(facts)

    assert report.errors == []
    assert osv.calls == [("pypi", "demo-pkg", "1.0.0")]
    assert [cve.id for cve in report.facts.osv_cves] == ["CVE-2025-55182", "CVE-2019-0001"]
    assert report.facts.cisa_kev_hits == ["CVE-2025-55182"]
    assert shodan.calls == []


def test_aggregator_maps_shodan_ports_and_cves(monkeypatch):
    _go_online(monkeypatch)
    osv = _FakeOsv()
    shodan = _FakeShodan(
        ShodanResult(ip="93.184.216.34", ports=[22, 443], cves=["CVE-2019-0708"])
    )
    service = ThreatIntelService(osv, _FakeKev(set()), shodan)
    facts = WellknownFacts(
        server_id="ip-server", status="live", endpoint_ip="93.184.216.34"
    )

    report = service.gather(facts)

    assert report.errors == []
    assert report.facts.shodan_ports == [22, 443]
    assert report.facts.shodan_cves == ["CVE-2019-0708"]
    assert report.facts.osv_cves == []
    assert osv.calls == []


def test_aggregator_source_failures_become_error_strings_without_secrets(monkeypatch):
    _go_online(monkeypatch)
    secret = _fake_key("vt_live_")
    osv = _FakeOsv(error=IntelUnavailable("osv failed " + secret))
    shodan = _FakeShodan(error=IntelUnavailable("shodan failed " + secret))
    vt = _FakeVt(error=IntelUnavailable("vt failed " + secret))
    service = ThreatIntelService(osv, _FakeKev(set()), shodan, vt)
    facts = WellknownFacts(
        server_id="broken-server",
        status="live",
        endpoint_url="https://api.example-public.org/mcp",
        endpoint_ip="93.184.216.34",
        package=PackageFacts(ecosystem="pypi", name="demo-pkg", version="1.0.0"),
    )

    report = service.gather(facts)

    assert set(report.errors) == {"osv unavailable", "shodan unavailable", "virustotal unavailable"}
    assert report.facts.osv_cves == []
    assert report.facts.cisa_kev_hits == []
    assert report.facts.shodan_ports == []
    assert report.facts.shodan_cves == []
    assert secret not in " ".join(report.errors)


def test_aggregator_offline_fails_closed_only_with_lookup_inputs():
    osv = _FakeOsv([OsvCve(id="CVE-2025-55182", severity="CRITICAL")])
    kev = _FakeKev({"CVE-2025-55182"})
    shodan = _FakeShodan(ShodanResult(ip="93.184.216.34", ports=[80]))
    service = ThreatIntelService(osv, kev, shodan, offline=True)

    package_report = service.gather(
        WellknownFacts(
            server_id="pkg-server",
            status="live",
            package=PackageFacts(ecosystem="pypi", name="demo-pkg", version="1.0.0"),
        )
    )
    ip_report = service.gather(
        WellknownFacts(server_id="ip-server", status="live", endpoint_ip="93.184.216.34")
    )
    bare_report = service.gather(WellknownFacts(server_id="bare-server", status="live"))

    assert package_report.errors == ["intel offline"]
    assert ip_report.errors == ["intel offline"]
    assert bare_report.errors == []
    assert package_report.facts == ThreatIntelFacts()
    assert ip_report.facts == ThreatIntelFacts()
    assert osv.calls == []
    assert kev.calls == []
    assert shodan.calls == []
