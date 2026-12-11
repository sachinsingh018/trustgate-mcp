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
) -> httpx.Response:
    with EgressProxy(SecretVault(env={}), resolver=system_resolver, transport=transport, timeout=timeout) as proxy:
        return proxy.request(method, url, json=json)
