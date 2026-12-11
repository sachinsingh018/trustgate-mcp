"""Remote sandbox adapters: Sandcovery cloud runner and BoxLite microVM runner."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

from sandbox.base import SandboxResult, SandboxRunner, SandboxSpec

__all__ = ["SandcoveryRunner"]


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _output_bytes(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _clip(text: str, limit: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


class _RemoteRunner(SandboxRunner):
    """Shared HTTP adapter: build a payload, POST it, map the JSON reply.

    The remote backend is only used when both the API key and base URL are set;
    otherwise the runner fails closed without touching the network.
    """

    ENV_API_KEY = ""
    ENV_BASE_URL = ""

    def __init__(
        self,
        name: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
    ) -> None:
        super().__init__(name)
        raw_key = api_key if api_key is not None else os.environ.get(self.ENV_API_KEY, "")
        raw_base = base_url if base_url is not None else os.environ.get(self.ENV_BASE_URL, "")
        self.api_key = raw_key.strip()
        self.base_url = raw_base.strip().rstrip("/")
        self.transport = transport
        self.timeout = timeout
        self.ttl_seconds = ttl_seconds

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.base_url)

    @property
    def endpoint(self) -> str:
        return f"{self.base_url}/run"

    def build_payload(self, spec: SandboxSpec) -> dict[str, Any]:
        """Return the backend-specific request body for `spec`."""
        raise NotImplementedError

    def run(self, spec: SandboxSpec) -> SandboxResult:
        blocked = self._preflight(spec)
        if blocked is not None:
            return blocked
        started = time.monotonic()
        if not self.configured:
            return self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                error=f"{self.name} backend not configured",
            )
        try:
            payload = self.build_payload(spec)
        except Exception as exc:
            return self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                error=f"{self.name} payload error: {type(exc).__name__}",
            )
        try:
            headers = {
                "Authorization": f"Bearer {self.api_key}",
                "Accept": "application/json",
            }
            with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
                response = client.post(self.endpoint, json=payload, headers=headers)
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("response body is not a JSON object")
            return self._map_response(spec, data, started)
        except Exception as exc:
            return self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                error=f"{self.name} backend error: {type(exc).__name__}",
            )

    def _map_response(
        self,
        spec: SandboxSpec,
        data: dict[str, Any],
        started: float,
    ) -> SandboxResult:
        exit_code = data.get("exit_code")
        if not isinstance(exit_code, int) or isinstance(exit_code, bool):
            raise ValueError("response missing integer exit_code")
        stdout = data.get("stdout", "")
        stderr = data.get("stderr", "")
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            raise ValueError("response stdout and stderr must be strings")
        timed_out = bool(data.get("timed_out", False))
        duration = _elapsed_ms(started)
        if _output_bytes(stdout) > spec.max_output_bytes:
            return self._result(
                ok=False,
                exit_code=exit_code,
                stdout=_clip(stdout, spec.max_output_bytes),
                stderr=stderr,
                timed_out=timed_out,
                truncated=True,
                duration_ms=duration,
                error="output_too_large",
            )
        if timed_out:
            return self._result(
                ok=False,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
                duration_ms=duration,
                error="timeout",
            )
        if exit_code != 0:
            return self._result(
                ok=False,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=duration,
                error=f"exit {exit_code}",
            )
        return self._result(
            ok=True,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration,
        )


class SandcoveryRunner(_RemoteRunner):
    """Sandcovery cloud sandbox adapter.

    Requests deny-all egress and a TTL reaper for short-lived verification runs.
    No network call happens unless SANDCOVERY_API_KEY and SANDCOVERY_BASE_URL are
    both present (or passed explicitly).
    """

    ENV_API_KEY = "SANDCOVERY_API_KEY"
    ENV_BASE_URL = "SANDCOVERY_BASE_URL"

    def __init__(
        self,
        name: str = "sandcovery",
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
    ) -> None:
        super().__init__(
            name,
            api_key=api_key,
            base_url=base_url,
            transport=transport,
            timeout=timeout,
            ttl_seconds=ttl_seconds,
        )

    def build_payload(self, spec: SandboxSpec) -> dict[str, Any]:
        return {
            "runtime": "python3.12",
            "egress": "deny_all",
            "ttl_seconds": int(self.ttl_seconds),
            "module": spec.module,
            "args": list(spec.args),
            "stdin_json": spec.stdin_json,
            "env": dict(spec.env),
            "timeout_s": spec.timeout_s,
            "max_output_bytes": spec.max_output_bytes,
        }
