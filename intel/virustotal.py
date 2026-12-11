"""VirusTotal v3 domain reputation client with a four requests per minute budget."""

from __future__ import annotations

import os
import time
from collections import deque
from threading import Lock
from typing import Any
from urllib.parse import quote

import httpx

from core.models import StrictModel
from intel.errors import IntelUnavailable

_BASE_URL = "https://www.virustotal.com/api/v3/domains/"
_TIMEOUT_SECONDS = 5.0
_RATE_LIMIT = 4
_RATE_WINDOW_SECONDS = 60.0


class VtVerdict(StrictModel):
    """Analysis counters for one domain from the VirusTotal last analysis."""

    domain: str
    malicious: int
    suspicious: int
    harmless: int


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value))
    if isinstance(value, str):
        try:
            return max(0, int(value.strip()))
        except ValueError:
            return default
    return default


class VirusTotalClient:
    """Optional VirusTotal lookup; disabled instances never raise and never call the network."""

    def __init__(
        self, api_key: str | None = None, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        key = api_key if api_key is not None else os.environ.get("VIRUSTOTAL_API_KEY", "")
        self._api_key = key.strip()
        self._transport = transport
        self.enabled = bool(self._api_key)
        self._sent: deque[float] = deque()
        self._lock = Lock()

    def domain_reputation(self, domain: str) -> VtVerdict | None:
        """Return the domain verdict, or None when disabled, rate limited, or unparseable."""

        if not self.enabled:
            return None
        value = domain.strip() if isinstance(domain, str) else ""
        if not value:
            raise IntelUnavailable("virustotal invalid domain")
        if not self._allow_request():
            return None
        try:
            with httpx.Client(transport=self._transport, timeout=_TIMEOUT_SECONDS) as client:
                response = client.get(
                    f"{_BASE_URL}{quote(value, safe='.-_')}", headers={"x-apikey": self._api_key}
                )
            response.raise_for_status()
            payload = response.json()
        except Exception as exc:
            raise IntelUnavailable("virustotal lookup failed") from exc
        if not isinstance(payload, dict):
            raise IntelUnavailable("virustotal lookup failed")
        data = payload.get("data")
        attributes = data.get("attributes") if isinstance(data, dict) else None
        stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
        if not isinstance(stats, dict):
            stats = {}
        return VtVerdict(
            domain=value,
            malicious=_as_int(stats.get("malicious")),
            suspicious=_as_int(stats.get("suspicious")),
            harmless=_as_int(stats.get("harmless")),
        )

    def _allow_request(self) -> bool:
        now = time.monotonic()
        with self._lock:
            while self._sent and now - self._sent[0] >= _RATE_WINDOW_SECONDS:
                self._sent.popleft()
            if len(self._sent) >= _RATE_LIMIT:
                return False
            self._sent.append(now)
            return True
