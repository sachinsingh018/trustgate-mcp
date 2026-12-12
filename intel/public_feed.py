"""Credential-free, DNS-pinned transport for the public threat feeds."""

from typing import Any

import httpx

from core.egress import EgressProxy
from core.ssrf import system_resolver
from core.vault import SecretVault


def request(
    method: str,
    url: str,
    *,
    transport: httpx.BaseTransport | None,
    timeout: float,
    json: Any = None,
    max_response_bytes: int = 1_048_576,
) -> httpx.Response:
    with EgressProxy(
        SecretVault(env={}),
        resolver=system_resolver,
        transport=transport,
        timeout=timeout,
        max_response_bytes=max_response_bytes,
    ) as proxy:
        return proxy.request(method, url, json=json)
