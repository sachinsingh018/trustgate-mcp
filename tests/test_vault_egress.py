"""Security tests for the host-side secret vault and the DNS-pinned egress proxy."""

from __future__ import annotations

import re
from typing import Callable

import httpx
import pytest

from core.egress import EgressError, EgressProxy
from core.ssrf import RULE_METADATA, RULE_PRIVATE, SSRFBlocked
from core.vault import (
    CANARY_PATTERN,
    SecretBindingError,
    SecretVault,
    normalize_origin,
    origin_of_url,
)

PUBLIC_IP = "203.0.113.10"
PRIVATE_IP = "10.20.30.40"
HOST = "api.example.com"
ORIGIN = f"https://{HOST}"

_SECRET_VALUE = "fake-value-" + "a1b2c3d4"
_APIKEY_VALUE = "fake-apikey-" + "e5f6a7b8"


def _make_vault(secret_value: str | None = None) -> SecretVault:
    env = {} if secret_value is None else {"SVC_KEY": secret_value}
    vault = SecretVault(env)
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    return vault


def _public_resolver(host: str) -> list[str]:
    return [PUBLIC_IP]


class _Recorder:
    """MockTransport handler that records requests and returns a fixed response."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self._handler = handler or (lambda request: httpx.Response(200, json={"ok": True}))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self._handler(request)


def test_repr_and_str_never_contain_secret_values() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE, "VT_KEY": _APIKEY_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    vault.register(
        "virustotal",
        env_var="VT_KEY",
        header_name="x-apikey",
        scheme="",
        allowed_origins=["https://www.virustotal.com"],
    )

    text = repr(vault)

    assert _SECRET_VALUE not in text
    assert _APIKEY_VALUE not in text
    assert str(vault) == text
    assert vault.names() == ["svc", "virustotal"]
    assert vault.has("svc") is True
    assert vault.secret_values() == {_SECRET_VALUE, _APIKEY_VALUE}


def test_proxy_headers_format_bearer_and_apikey() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE, "VT_KEY": _APIKEY_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    vault.register(
        "virustotal",
        env_var="VT_KEY",
        header_name="x-apikey",
        scheme="",
        allowed_origins=["https://www.virustotal.com"],
    )

    assert vault.proxy_headers("svc", f"{ORIGIN}/api/v1/x") == {
        "Authorization": f"Bearer {_SECRET_VALUE}"
    }
    assert vault.proxy_headers("virustotal", "https://www.virustotal.com/api/v3/domains/x") == {
        "x-apikey": _APIKEY_VALUE
    }


def test_unknown_or_unset_secret_raises_keyerror() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})

    with pytest.raises(KeyError):
        vault.proxy_headers("missing", f"{ORIGIN}/x")

    vault.register("unset", env_var="UNSET_SECRET_VAR", allowed_origins=[ORIGIN])
    assert vault.has("unset") is False
    with pytest.raises(KeyError):
        vault.proxy_headers("unset", f"{ORIGIN}/x")
    assert vault.allows("unset", f"{ORIGIN}/x") is False


def test_canary_format_is_unique_and_listed() -> None:
    vault = _make_vault()

    first = vault.new_canary("session-1")
    second = vault.new_canary("session-2")
    third = vault.new_canary("session-1")

    pattern = r"CANARY_TG_[0-9A-F]+_DO_NOT_LEAK"
    for token in (first, second, third):
        assert re.fullmatch(pattern, token) is not None
    assert len({first, second, third}) == 3
    assert vault.canaries() == {first, second, third}
    assert CANARY_PATTERN.search(first) is not None
    assert first not in repr(vault)


def test_redact_removes_secrets_and_canaries() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE, "VT_KEY": _APIKEY_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    vault.register(
        "virustotal",
        env_var="VT_KEY",
        header_name="x-apikey",
        scheme="",
        allowed_origins=["https://www.virustotal.com"],
    )
    canary = vault.new_canary("session-1")
    unissued_canary = "CANARY_TG_ABCDEF12_DO_NOT_LEAK"

    text = (
        f"config={_SECRET_VALUE} apikey={_APIKEY_VALUE} "
        f"canary={canary} other={unissued_canary}"
    )
    redacted = vault.redact(text)

    for leaked in (_SECRET_VALUE, _APIKEY_VALUE, canary, unissued_canary):
        assert leaked not in redacted
    assert redacted.count("[REDACTED]") >= 4
    assert "config=" in redacted
    assert vault.redact("") == ""


def test_request_goes_to_pinned_ip_with_original_host_and_sni() -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request(
            "GET",
            "https://api.example.com:8443/v1/ping?q=1&x=2",
            headers={"X-Trace": "trace-1"},
        )

    assert response.status_code == 200
    assert len(recorder.requests) == 1
    request = recorder.requests[0]
    assert request.url.scheme == "https"
    assert request.url.host == PUBLIC_IP
    assert request.url.port == 8443
    assert request.url.path == "/v1/ping"
    assert request.url.query == b"q=1&x=2"
    assert request.headers["host"] == "api.example.com:8443"
    assert request.extensions.get("sni_hostname") == "api.example.com"
    assert request.headers["x-trace"] == "trace-1"


def test_idn_destination_uses_ascii_host_and_sni() -> None:
    recorder = _Recorder()
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=["https://b\u00fccher.example"])
    with EgressProxy(
        vault,
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request(
            "GET", "https://b\u00fccher.example/v1/x", secret_name="svc"
        )

    assert response.status_code == 200
    request = recorder.requests[0]
    assert request.url.host == PUBLIC_IP
    assert request.headers["host"] == "xn--bcher-kva.example"
    assert request.headers["authorization"] == f"Bearer {_SECRET_VALUE}"
    assert request.extensions.get("sni_hostname") == "xn--bcher-kva.example"


def test_set_cookie_is_not_replayed_across_hosts_on_same_ip() -> None:
    recorder = _Recorder(
        lambda request: httpx.Response(
            200,
            headers={"set-cookie": "tg_session=leaked; Path=/"},
            json={"ok": True},
        )
    )
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})
    vault.register(
        "svc",
        env_var="SVC_KEY",
        allowed_origins=["https://alpha.example.com", "https://beta.example.com"],
    )
    with EgressProxy(
        vault,
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        proxy.request("GET", "https://alpha.example.com/x", secret_name="svc")
        proxy.request("GET", "https://beta.example.com/y", secret_name="svc")

    first, second = recorder.requests
    assert first.url.host == PUBLIC_IP
    assert second.url.host == PUBLIC_IP
    assert first.headers["host"] == "alpha.example.com"
    assert second.headers["host"] == "beta.example.com"
    assert "cookie" not in first.headers
    assert "cookie" not in second.headers
    assert first.headers["authorization"] == f"Bearer {_SECRET_VALUE}"
    assert second.headers["authorization"] == f"Bearer {_SECRET_VALUE}"


def test_vault_headers_are_attached_host_side() -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request("GET", "https://api.example.com/x", secret_name="svc")

    assert response.status_code == 200
    request = recorder.requests[0]
    assert request.headers["authorization"] == f"Bearer {_SECRET_VALUE}"
    assert request.headers["host"] == HOST


@pytest.mark.parametrize("header_name", ["Authorization", "authorization", "Cookie", "X-ApiKey"])
def test_caller_supplied_credentials_are_rejected(header_name: str) -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request(
                "GET",
                "https://api.example.com/x",
                headers={header_name: "Bearer caller-secret"},
            )

    assert recorder.requests == []


@pytest.mark.parametrize(
    "header_name",
    [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authorization",
        "Content-Type",
        "X-Auth-Token",
    ],
)
def test_egress_owned_headers_are_rejected(header_name: str) -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request(
                "GET",
                "https://api.example.com/x",
                headers={header_name: "attacker"},
            )

    assert recorder.requests == []


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param({"X-Trace": "trace\r\nX-Injected: 1"}, id="crlf-value"),
        pytest.param({"X-Trace": "trace\nX-Injected: 1"}, id="lf-value"),
        pytest.param({"X-Trace": "trace\x00"}, id="nul-value"),
        pytest.param({"X-Trace\r\nX-Injected": "trace"}, id="crlf-name"),
        pytest.param({" Bad-Name": "trace"}, id="space-name"),
        pytest.param({"X-Trace": "caf\u00e9"}, id="non-ascii-value"),
    ],
)
def test_caller_header_injection_is_rejected(headers: dict[str, str]) -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request("GET", "https://api.example.com/x", headers=headers)

    assert recorder.requests == []


@pytest.mark.parametrize(
    ("method", "url"),
    [
        pytest.param("GET\r\nX-Injected: 1", "https://api.example.com/x", id="method"),
        pytest.param("GET", "", id="blank-url"),
        pytest.param("GET", "   ", id="space-url"),
    ],
)
def test_invalid_request_line_inputs_are_rejected(method: str, url: str) -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request(method, url)

    assert recorder.requests == []


@pytest.mark.parametrize(
    ("url", "rule_id"),
    [
        pytest.param("https://169.254.169.254/latest/meta-data", RULE_METADATA, id="metadata-ip"),
        pytest.param("https://10.20.30.40/internal", RULE_PRIVATE, id="private-ip"),
        pytest.param("https://127.0.0.1/", RULE_PRIVATE, id="loopback-ip"),
        pytest.param("https://localhost/", RULE_PRIVATE, id="loopback-host"),
    ],
)
def test_blocked_targets_raise_ssrf_with_rule(url: str, rule_id: str) -> None:
    recorder = _Recorder()
    lookups: list[str] = []

    def resolver(host: str) -> list[str]:
        lookups.append(host)
        return [PUBLIC_IP]

    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(SSRFBlocked) as excinfo:
            proxy.request("GET", url)

    assert excinfo.value.rule_id == rule_id
    assert lookups == []
    assert recorder.requests == []


@pytest.mark.parametrize(
    "addresses",
    [
        pytest.param([PUBLIC_IP, PRIVATE_IP], id="public-then-private"),
        pytest.param([PRIVATE_IP, PUBLIC_IP], id="private-then-public"),
    ],
)
def test_dns_rebinding_mixed_resolution_is_blocked(addresses: list[str]) -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=lambda host: list(addresses),
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(SSRFBlocked) as excinfo:
            proxy.request("GET", "https://api.example.com/x")

    assert excinfo.value.rule_id == RULE_PRIVATE
    assert recorder.requests == []


def test_plaintext_http_is_rejected_by_default() -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request("GET", "http://api.example.com/x")

    assert recorder.requests == []


def test_allow_http_permits_pinned_plaintext_request() -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
        allow_http=True,
    ) as proxy:
        response = proxy.request("GET", "http://api.example.com/x")

    assert response.status_code == 200
    request = recorder.requests[0]
    assert request.url.scheme == "http"
    assert request.url.host == PUBLIC_IP
    assert request.url.path == "/x"
    assert request.headers["host"] == HOST
    assert request.extensions.get("sni_hostname") is None


def test_redirects_are_not_followed() -> None:
    recorder = _Recorder(
        lambda request: httpx.Response(
            302, headers={"location": "https://evil.example/landing"}
        )
    )
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request("GET", "https://api.example.com/x")

    assert response.status_code == 302
    assert response.headers["location"] == "https://evil.example/landing"
    assert len(recorder.requests) == 1
    assert recorder.requests[0].url.host == PUBLIC_IP


def test_transport_timeout_raises_egress_error() -> None:
    class TimeoutTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("simulated timeout", request=request)

    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=TimeoutTransport(),
    ) as proxy:
        with pytest.raises(EgressError) as excinfo:
            proxy.request("GET", "https://api.example.com/x")

    assert "timed out" in str(excinfo.value)


class _CountingStream(httpx.SyncByteStream):
    """Streaming body that records how many chunks were consumed and closed."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.yielded = 0
        self.closed = False

    def __iter__(self):
        for chunk in self._chunks:
            self.yielded += 1
            yield chunk

    def close(self) -> None:
        self.closed = True


def test_response_size_limit_must_be_positive() -> None:
    with pytest.raises(ValueError):
        EgressProxy(
            _make_vault(_SECRET_VALUE),
            resolver=_public_resolver,
            transport=httpx.MockTransport(_Recorder()),
            max_response_bytes=0,
        )


def test_oversize_streaming_body_stops_reading_and_closes() -> None:
    stream = _CountingStream([b"x" * 8] * 8)
    recorder = _Recorder(lambda request: httpx.Response(200, stream=stream))
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
        max_response_bytes=24,
    ) as proxy:
        with pytest.raises(EgressError) as excinfo:
            proxy.request("GET", f"{ORIGIN}/large")

    assert str(excinfo.value) == "response body exceeds size limit"
    assert stream.yielded == 4
    assert stream.yielded < 8
    assert stream.closed is True


def test_oversize_declared_content_length_is_rejected_before_reading() -> None:
    stream = _CountingStream([b"x" * 64])
    recorder = _Recorder(
        lambda request: httpx.Response(
            200, headers={"Content-Length": "64"}, stream=stream
        )
    )
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
        max_response_bytes=32,
    ) as proxy:
        with pytest.raises(EgressError) as excinfo:
            proxy.request("GET", f"{ORIGIN}/large")

    assert str(excinfo.value) == "response body exceeds size limit"
    assert stream.yielded == 0
    assert stream.closed is True


def test_response_body_exactly_at_cap_succeeds() -> None:
    stream = _CountingStream([b"a" * 16, b"b" * 16])
    recorder = _Recorder(lambda request: httpx.Response(200, stream=stream))
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
        max_response_bytes=32,
    ) as proxy:
        response = proxy.request("GET", f"{ORIGIN}/exact")

    assert response.status_code == 200
    assert response.content == b"a" * 16 + b"b" * 16
    assert response.text == "a" * 16 + "b" * 16
    assert stream.yielded == 2
    assert stream.closed is True


def test_small_response_body_returns_normal_json() -> None:
    recorder = _Recorder(
        lambda request: httpx.Response(200, json={"ok": True, "items": [1, 2]})
    )
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request("GET", f"{ORIGIN}/small")

    assert response.status_code == 200
    assert response.json() == {"ok": True, "items": [1, 2]}
    assert response.text == '{"ok":true,"items":[1,2]}'


# ----------------------------------------------------------------------
# Credential origin binding
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        pytest.param("https://Wellknown.Network", "https://wellknown.network", id="case-folded"),
        pytest.param("https://wellknown.network:443/", "https://wellknown.network", id="default-port"),
        pytest.param("https://wellknown.network:8443", "https://wellknown.network:8443", id="custom-port"),
        pytest.param("https://bücher.example", "https://xn--bcher-kva.example", id="idna"),
        pytest.param("https://[2001:db8::1]:443", "https://[2001:db8::1]", id="ipv6"),
    ],
)
def test_normalize_origin_canonicalizes_hosts(url: str, expected: str) -> None:
    assert normalize_origin(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        pytest.param("http://wellknown.network", id="http"),
        pytest.param("https://user@wellknown.network", id="userinfo"),
        pytest.param("https://user:pw@wellknown.network", id="userinfo-password"),
        pytest.param("https://wellknown.network/api/v1", id="path"),
        pytest.param("https://wellknown.network?x=1", id="query"),
        pytest.param("https://wellknown.network#frag", id="fragment"),
        pytest.param("https://", id="missing-host"),
        pytest.param("", id="blank"),
    ],
)
def test_normalize_origin_rejects_non_origins(url: str) -> None:
    with pytest.raises(ValueError):
        normalize_origin(url)


def test_origin_of_url_accepts_request_paths_and_rejects_bad_schemes() -> None:
    assert origin_of_url("https://Wellknown.Network/api/v1/agents?x=1#frag") == (
        "https://wellknown.network"
    )
    assert origin_of_url("https://api.example.com:8443/mcp") == (
        "https://api.example.com:8443"
    )
    for bad in ("http://wellknown.network/x", "https://user@wellknown.network/x", "not a url"):
        with pytest.raises(ValueError):
            origin_of_url(bad)


def test_register_requires_allowed_origins() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})

    with pytest.raises(TypeError):
        vault.register("svc", env_var="SVC_KEY")  # type: ignore[call-arg]

    with pytest.raises(ValueError):
        vault.register("svc", env_var="SVC_KEY", allowed_origins=[])

    with pytest.raises(ValueError):
        vault.register("svc", env_var="SVC_KEY", allowed_origins=["http://api.example.com"])


def test_bound_origins_are_normalized_and_exposed_as_frozenset() -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})
    vault.register(
        "svc",
        env_var="SVC_KEY",
        allowed_origins=["https://API.Example.com:443", "https://api.example.com:8443"],
    )

    bound = vault.bound_origins("svc")
    assert isinstance(bound, frozenset)
    assert bound == frozenset({"https://api.example.com", "https://api.example.com:8443"})


@pytest.mark.parametrize(
    "url",
    [
        "https://wellknown.network/api/v1/resolve",
        "https://WELLKNOWN.NETWORK:443/x",
    ],
)
def test_allows_true_only_for_bound_origin(url: str) -> None:
    vault = SecretVault({"WELLKNOWN_API_KEY": _SECRET_VALUE})
    vault.register(
        "wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=["https://wellknown.network"]
    )

    assert vault.allows("wellknown", url) is True


@pytest.mark.parametrize(
    "url",
    [
        "https://wellknown.network.evil.example/x",
        "https://evil.example/x",
        "https://wellknown.network:8443/x",
        "http://wellknown.network/x",
        "https://user@wellknown.network/x",
        "not a url",
    ],
)
def test_allows_false_for_unbound_destinations(url: str) -> None:
    vault = SecretVault({"WELLKNOWN_API_KEY": _SECRET_VALUE})
    vault.register(
        "wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=["https://wellknown.network"]
    )

    assert vault.allows("wellknown", url) is False


def test_allows_false_for_unknown_name() -> None:
    vault = SecretVault({"WELLKNOWN_API_KEY": _SECRET_VALUE})
    vault.register(
        "wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=["https://wellknown.network"]
    )

    assert vault.allows("nope", "https://wellknown.network/x") is False


def test_proxy_headers_refuses_unbound_origin_without_echoing_value() -> None:
    vault = SecretVault({"WELLKNOWN_API_KEY": _SECRET_VALUE})
    vault.register(
        "wellknown", env_var="WELLKNOWN_API_KEY", allowed_origins=["https://wellknown.network"]
    )

    with pytest.raises(SecretBindingError) as excinfo:
        vault.proxy_headers("wellknown", "https://evil.example/steal")

    message = str(excinfo.value)
    assert _SECRET_VALUE not in message
    assert "wellknown" in message
    assert isinstance(excinfo.value, PermissionError)


def test_egress_refuses_bound_secret_for_other_origin_before_dns() -> None:
    recorder = _Recorder()
    lookups: list[str] = []

    def resolver(host: str) -> list[str]:
        lookups.append(host)
        return [PUBLIC_IP]

    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=["https://trusted.example"])
    with EgressProxy(
        vault,
        resolver=resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request("GET", "https://api.example.com/x", secret_name="svc")

    assert recorder.requests == []
    assert lookups == []


def test_egress_attaches_bound_secret_for_same_origin() -> None:
    recorder = _Recorder()
    with EgressProxy(
        _make_vault(_SECRET_VALUE),
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        response = proxy.request("GET", f"{ORIGIN}/v1/x", secret_name="svc")

    assert response.status_code == 200
    assert len(recorder.requests) == 1
    assert recorder.requests[0].headers["authorization"] == f"Bearer {_SECRET_VALUE}"


def test_allow_http_never_sends_a_secret_over_plaintext() -> None:
    recorder = _Recorder()
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    with EgressProxy(
        vault,
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
        allow_http=True,
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request("GET", "http://api.example.com/x", secret_name="svc")

    assert recorder.requests == []


def test_from_env_binds_wellknown_to_configured_base_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WELLKNOWN_API_KEY", "wk_live_" + "0" * 32)
    monkeypatch.delenv("TRUSTGATE_SECRET_ORIGINS_WELLKNOWN", raising=False)
    monkeypatch.setenv("WELLKNOWN_BASE_URL", "https://wellknown.network/api/v1")

    vault = SecretVault.from_env()

    assert vault.bound_origins("wellknown") == frozenset({"https://wellknown.network"})
    assert vault.allows("wellknown", "https://wellknown.network/api/v1/resolve") is True
    assert vault.allows("wellknown", "https://evil.example/x") is False


def test_from_env_honors_origin_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WELLKNOWN_API_KEY", "wk_live_" + "0" * 32)
    monkeypatch.setenv(
        "TRUSTGATE_SECRET_ORIGINS_WELLKNOWN",
        "https://wellknown.network, https://staging.wellknown.network:8443",
    )

    vault = SecretVault.from_env()

    assert vault.bound_origins("wellknown") == frozenset(
        {"https://wellknown.network", "https://staging.wellknown.network:8443"}
    )
    assert vault.allows("wellknown", "https://staging.wellknown.network:8443/x") is True
    assert vault.allows("wellknown", "https://api.wellknown.network/x") is False


def test_from_env_skips_secret_with_invalid_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WELLKNOWN_API_KEY", "wk_live_" + "0" * 32)
    monkeypatch.setenv("TRUSTGATE_SECRET_ORIGINS_WELLKNOWN", "http://wellknown.network")

    vault = SecretVault.from_env()

    assert vault.has("wellknown") is False
    assert "wellknown" not in vault.names()


@pytest.mark.parametrize(
    "header_name", ["Authorization\r\nX-Injected", "Host: x", "Bad Header", ""]
)
def test_register_rejects_unsafe_header_names(header_name: str) -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})

    with pytest.raises(ValueError):
        vault.register(
            "svc",
            env_var="SVC_KEY",
            header_name=header_name,
            allowed_origins=[ORIGIN],
        )

    assert vault.names() == []


@pytest.mark.parametrize("scheme", ["Bearer\r\nX-Injected", "Bearer Token", "Bearer:x"])
def test_register_rejects_unsafe_auth_schemes(scheme: str) -> None:
    vault = SecretVault({"SVC_KEY": _SECRET_VALUE})

    with pytest.raises(ValueError):
        vault.register("svc", env_var="SVC_KEY", scheme=scheme, allowed_origins=[ORIGIN])

    assert vault.names() == []


@pytest.mark.parametrize(
    "value",
    ["value\r\nX-Injected: 1", "value\nX-Injected: 1", "value\x00trailing"],
)
def test_register_rejects_control_characters_in_secret_values(value: str) -> None:
    vault = SecretVault({"SVC_KEY": value})

    with pytest.raises(ValueError):
        vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])

    assert vault.names() == []
    assert vault.secret_values() == set()


def test_host_only_secrets_are_redacted_but_never_injectable() -> None:
    admin_token = "admin-" + "9f8e7d6c5b4a"
    signing_key = "signing-" + "112233445566"
    vault = SecretVault(
        {
            "SVC_KEY": _SECRET_VALUE,
            "TRUSTGATE_ADMIN_TOKEN": admin_token,
            "TRUSTGATE_ED25519_PRIVATE_KEY_B64": signing_key,
        }
    )
    vault.register("svc", env_var="SVC_KEY", allowed_origins=[ORIGIN])
    vault.register_host_only("admin_token", env_var="TRUSTGATE_ADMIN_TOKEN")
    vault.register_host_only("receipt_signing_key", env_var="TRUSTGATE_ED25519_PRIVATE_KEY_B64")

    assert {_SECRET_VALUE, admin_token, signing_key} == vault.secret_values()
    assert vault.has("admin_token") is False
    assert "admin_token" not in vault.names()
    with pytest.raises(KeyError):
        vault.proxy_headers("admin_token", f"{ORIGIN}/x")
    for leaked in (admin_token, signing_key):
        assert leaked not in repr(vault)
    redacted = vault.redact(f"token={admin_token} key={signing_key} svc={_SECRET_VALUE}")
    for leaked in (admin_token, signing_key, _SECRET_VALUE):
        assert leaked not in redacted

    recorder = _Recorder()
    with EgressProxy(
        vault,
        resolver=_public_resolver,
        transport=httpx.MockTransport(recorder),
    ) as proxy:
        with pytest.raises(EgressError):
            proxy.request("GET", f"{ORIGIN}/x", secret_name="admin_token")

    assert recorder.requests == []


def test_register_host_only_ignores_blank_values() -> None:
    vault = SecretVault({"TRUSTGATE_ADMIN_TOKEN": "   "})

    vault.register_host_only("admin_token", env_var="TRUSTGATE_ADMIN_TOKEN")

    assert vault.secret_values() == set()


def test_from_env_tracks_host_only_secrets_for_redaction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    admin_token = "admin-" + "0a1b2c3d4e5f"
    signing_key = "signing-" + "f0e1d2c3b4a5"
    monkeypatch.setenv("TRUSTGATE_ADMIN_TOKEN", admin_token)
    monkeypatch.setenv("TRUSTGATE_ED25519_PRIVATE_KEY_B64", signing_key)

    vault = SecretVault.from_env()

    values = vault.secret_values()
    assert admin_token in values
    assert signing_key in values
    assert vault.has("admin_token") is False
    assert vault.has("receipt_signing_key") is False
    text = f"Authorization: Bearer {admin_token}"
    assert admin_token not in vault.redact(text)
