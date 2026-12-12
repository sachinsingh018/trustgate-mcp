"""Host-side egress proxy: DNS-pinned HTTP with credentials attached only here."""

from __future__ import annotations

import re
from collections.abc import Callable
from http.cookiejar import Cookie, CookieJar
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from core.ssrf import pin_url, system_resolver
from core.vault import SecretBindingError, SecretVault

DEFAULT_PORTS = {"http": 80, "https": 443}

# RFC 7230 token characters for methods and header names.
_HTTP_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Visible ASCII only: CR, LF, NUL, and other controls must never reach a header.
_HEADER_VALUE = re.compile(r"^[\x20-\x7e]*$")

# Headers a caller must never supply: the vault attaches credentials, and the
# proxy owns framing, routing, and hop-by-hop headers.
REFUSED_CALLER_HEADERS = frozenset(
    {
        "api-key",
        "authorization",
        "connection",
        "content-encoding",
        "content-length",
        "content-type",
        "cookie",
        "expect",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "set-cookie",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-api-key",
        "x-apikey",
        "x-auth-token",
        "x-goog-api-key",
    }
)


class EgressError(Exception):
    """Raised when an outbound request cannot be made safely."""


def _url_host(host: str) -> str:
    """Bracket IPv6 literals for use inside a URL or Host header."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _header_host(host: str) -> str:
    """IDNA-encode a hostname so Host and SNI stay valid ASCII."""

    if ":" in host:
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


class _DiscardingCookies(CookieJar):
    """Never store cookies: the transport URL identifies a pinned IP, not an origin."""

    def set_cookie(self, cookie: Cookie) -> None:
        return None


def _validated_caller_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Return caller headers after syntax and ownership checks."""

    validated: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise EgressError("caller header names and values must be strings")
        if not _HTTP_TOKEN.fullmatch(key):
            raise EgressError(f"caller header name {key!r} is not a valid HTTP token")
        if key.lower() in REFUSED_CALLER_HEADERS:
            raise EgressError(f"caller header {key} is refused; the egress proxy owns it")
        if not _HEADER_VALUE.fullmatch(value):
            raise EgressError(f"caller header {key} has an unsafe value")
        validated[key] = value
    return validated


class EgressProxy:
    """Outbound HTTP client that pins DNS, blocks SSRF, and injects secrets.

    Requests never follow redirects (3xx responses are returned to the caller),
    never carry caller-supplied credentials, and never replay cookies a server
    set on an earlier response. Any DNS pinning failure raises
    `core.ssrf.SSRFBlocked`; any other transport problem raises `EgressError`.
    """

    def __init__(
        self,
        vault: SecretVault,
        *,
        resolver: Callable[[str], list[str]] = system_resolver,
        transport: httpx.BaseTransport | None = None,
        allow_http: bool = False,
        timeout: float = 5.0,
        max_response_bytes: int = 1_048_576,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive")
        self._vault = vault
        self._resolver = resolver
        self._allow_http = allow_http
        self._max_response_bytes = max_response_bytes
        # trust_env=False keeps HTTP(S)_PROXY, ALL_PROXY, and SSL_CERT_FILE from
        # hijacking a pinned request. Keepalive is disabled so a connection to a
        # pinned IP is never reused for another hostname, which would skip
        # certificate verification for that hostname and its SNI value.
        self._client = httpx.Client(
            cookies=_DiscardingCookies(),
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            verify=True,
            trust_env=False,
            http1=True,
            http2=False,
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=0),
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        secret_name: str | None = None,
        json: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Issue one pinned request, attaching the named vault secret host-side."""
        if not isinstance(method, str) or not _HTTP_TOKEN.fullmatch(method):
            raise EgressError("invalid http method")
        if not isinstance(url, str) or not url.strip():
            raise EgressError("url is required")
        caller_headers = _validated_caller_headers(headers)

        if secret_name is not None and not self._vault.allows(secret_name, url):
            raise EgressError(
                f"secret {secret_name} is not bound to destination origin"
            )

        target = pin_url(url, self._resolver)
        scheme = (target.scheme or "").lower()
        if scheme == "http":
            if not self._allow_http:
                raise EgressError("plaintext http is disabled; use https or allow_http")
        elif scheme != "https":
            raise EgressError(f"unsupported URL scheme: {target.scheme or 'none'}")
        if secret_name is not None and scheme != "https":
            raise EgressError("credentials are only attached over https")

        parts = urlsplit(target.url)
        default_port = DEFAULT_PORTS[scheme]
        port = target.port or default_port
        pinned_netloc = _url_host(str(target.ip))
        if port != default_port:
            pinned_netloc = f"{pinned_netloc}:{port}"
        pinned_url = urlunsplit(
            (scheme, pinned_netloc, parts.path or "/", parts.query, "")
        )

        header_host = _header_host(str(target.host))
        host_netloc = _url_host(header_host)
        if port != default_port:
            host_netloc = f"{host_netloc}:{port}"

        request_headers = dict(caller_headers)
        if secret_name is not None:
            try:
                request_headers.update(self._vault.proxy_headers(secret_name, url))
            except (KeyError, SecretBindingError) as exc:
                raise EgressError(
                    f"secret {secret_name} is not bound to destination origin"
                ) from exc
        # The proxy owns Host: drop any vault or caller variant, then pin the
        # original hostname so the upstream sees the name that was validated.
        request_headers = {
            key: value for key, value in request_headers.items() if key.lower() != "host"
        }
        request_headers["Host"] = host_netloc
        extensions = {"sni_hostname": header_host} if scheme == "https" else None

        # An explicit per-request timeout overrides the client default for this
        # call only; None keeps the configured default untouched.
        timeout_kwargs: dict[str, Any] = {} if timeout is None else {"timeout": timeout}

        response: httpx.Response | None = None
        try:
            request = self._client.build_request(
                method.upper(),
                pinned_url,
                headers=request_headers,
                json=json,
                extensions=extensions,
                **timeout_kwargs,
            )
            response = self._client.send(
                request, stream=True, follow_redirects=False
            )
            body = self._read_capped(response)
        except EgressError:
            if response is not None:
                response.close()
            raise
        except httpx.TimeoutException as exc:
            if response is not None:
                response.close()
            raise EgressError("egress request timed out") from exc
        except (httpx.InvalidURL, httpx.HTTPError) as exc:
            if response is not None:
                response.close()
            raise EgressError(
                f"egress request failed: {type(exc).__name__}"
            ) from exc
        except BaseException:
            if response is not None:
                response.close()
            raise

        response._content = body
        response.close()
        return response

    def _read_capped(self, response: httpx.Response) -> bytes:
        """Read a streamed response, failing closed past the configured cap."""
        content_length = response.headers.get("content-length")
        if content_length is not None:
            try:
                declared_bytes = int(content_length)
            except ValueError:
                raise EgressError("invalid response content-length") from None
            if declared_bytes < 0:
                raise EgressError("invalid response content-length")
            if declared_bytes > self._max_response_bytes:
                raise EgressError("response body exceeds size limit")

        chunks: list[bytes] = []
        total_bytes = 0
        for chunk in response.iter_bytes():
            total_bytes += len(chunk)
            if total_bytes > self._max_response_bytes:
                raise EgressError("response body exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "EgressProxy":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
