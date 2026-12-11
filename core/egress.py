"""Host-side egress proxy: DNS-pinned HTTP with credentials attached only here."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from core.ssrf import pin_url, system_resolver
from core.vault import SecretBindingError, SecretVault

DEFAULT_PORTS = {"http": 80, "https": 443}

# Credential headers a caller must never supply; the vault attaches them.
REFUSED_CALLER_HEADERS = frozenset({"authorization", "cookie", "x-apikey"})


class EgressError(Exception):
    """Raised when an outbound request cannot be made safely."""


def _url_host(host: str) -> str:
    """Bracket IPv6 literals for use inside a URL or Host header."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


class EgressProxy:
    """Outbound HTTP client that pins DNS, blocks SSRF, and injects secrets.

    Requests never follow redirects (3xx responses are returned to the caller)
    and never carry caller-supplied credentials. Any DNS pinning failure raises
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
    ) -> None:
        self._vault = vault
        self._resolver = resolver
        self._allow_http = allow_http
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        secret_name: str | None = None,
        json: Any = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Issue one pinned request, attaching the named vault secret host-side."""
        caller_headers: dict[str, str] = dict(headers or {})
        for key in caller_headers:
            if key.lower() in REFUSED_CALLER_HEADERS:
                raise EgressError(
                    f"caller header {key} is refused; credentials are attached by the vault"
                )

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

        parts = urlsplit(target.url)
        default_port = DEFAULT_PORTS[scheme]
        port = target.port or default_port
        pinned_netloc = _url_host(str(target.ip))
        if port != default_port:
            pinned_netloc = f"{pinned_netloc}:{port}"
        pinned_url = urlunsplit(
            (scheme, pinned_netloc, parts.path or "/", parts.query, "")
        )

        host_netloc = _url_host(str(target.host))
        if port != default_port:
            host_netloc = f"{host_netloc}:{port}"

        request_headers = {
            key: value for key, value in caller_headers.items() if key.lower() != "host"
        }
        request_headers["Host"] = host_netloc
        extensions = {"sni_hostname": str(target.host)} if scheme == "https" else None

        if secret_name is not None:
            try:
                request_headers.update(self._vault.proxy_headers(secret_name, url))
            except (KeyError, SecretBindingError) as exc:
                raise EgressError(
                    f"secret {secret_name} is not bound to destination origin"
                ) from exc

        try:
            return self._client.request(
                method.upper(),
                pinned_url,
                headers=request_headers,
                json=json,
                extensions=extensions,
            )
        except httpx.TimeoutException as exc:
            raise EgressError("egress request timed out") from exc
        except (httpx.InvalidURL, httpx.HTTPError) as exc:
            raise EgressError(
                f"egress request failed: {type(exc).__name__}"
            ) from exc

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "EgressProxy":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
