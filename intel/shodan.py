"""Shodan InternetDB client that refuses private and metadata addresses."""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx
from pydantic import Field

from core.models import StrictModel
from intel import public_feed
from intel.errors import IntelUnavailable

_BASE_URL = "https://internetdb.shodan.io"


class ShodanResult(StrictModel):
    """Open ports, CVEs, tags, and hostnames reported for a single IP."""

    ip: str
    ports: list[int] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    items: list[str] = []
    for entry in value:
        if isinstance(entry, str) and entry.strip():
            items.append(entry.strip())
    return items


def _int_list(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    items: list[int] = []
    for entry in value:
        if isinstance(entry, bool):
            continue
        if isinstance(entry, int):
            items.append(entry)
        elif isinstance(entry, str) and entry.strip().isdigit():
            items.append(int(entry.strip()))
    return items


class ShodanInternetDB:
    """Look up InternetDB exposure facts for a public IP address."""

    def __init__(
        self, *, transport: httpx.BaseTransport | None = None, timeout: float = 5.0
    ) -> None:
        self._transport = transport
        self._timeout = timeout

    def lookup(self, ip: str) -> ShodanResult:
        """Return exposure facts, or an empty result for blocked IPs and unknown hosts."""

        value = ip.strip() if isinstance(ip, str) else ""
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise IntelUnavailable("shodan invalid ip") from exc
        target = str(address)
        try:
            from core.ssrf import classify_ip
        except Exception as exc:
            raise IntelUnavailable("shodan ssrf classifier unavailable") from exc
        try:
            blocked = classify_ip(target)
        except Exception as exc:
            raise IntelUnavailable("shodan ssrf classifier unavailable") from exc
        if blocked is not None:
            return ShodanResult(ip=target)
        url_target = f"[{target}]" if address.version == 6 else target
        try:
            response = public_feed.request(
                "GET", f"{_BASE_URL}/{url_target}", transport=self._transport, timeout=self._timeout
            )
        except Exception as exc:
            raise IntelUnavailable("shodan lookup failed") from exc
        if response.status_code == 404:
            return ShodanResult(ip=target)
        try:
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            raise IntelUnavailable("shodan lookup failed") from exc
        if not isinstance(data, dict):
            raise IntelUnavailable("shodan lookup failed")
        return ShodanResult(
            ip=target,
            ports=_int_list(data.get("ports")),
            cves=_string_list(data.get("cves")),
            tags=_string_list(data.get("tags")),
            hostnames=_string_list(data.get("hostnames")),
        )
