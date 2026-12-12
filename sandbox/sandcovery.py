"""Remote sandbox adapters: shared cloud lifecycle plus the Sandcovery runner.

Every remote call goes through `core.egress.EgressProxy`: DNS is pinned and
SSRF checked, the API key is bound to the configured https origin inside a
host-side `SecretVault`, and the bearer header is attached only by the proxy.
A remote run is always create, exec, then delete; delete runs in `finally` so
a failed exec never leaks a billed sandbox. The exec command ships only the
allowlisted runtime from `sandbox.remote_runtime`.
"""

from __future__ import annotations

import logging
import math
import os
import re
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx

from core.egress import EgressError, EgressProxy
from core.ssrf import SSRFBlocked, system_resolver
from core.vault import SecretVault, origin_of_url
from sandbox.base import SandboxResult, SandboxRunner, SandboxSpec
from sandbox.remote_runtime import bootstrap_command

__all__ = ["SandcoveryRunner", "DEFAULT_SANDCOVERY_BASE_URL", "DEFAULT_SANDCOVERY_SLUG"]

_log = logging.getLogger(__name__)

DEFAULT_SANDCOVERY_BASE_URL = "https://www.sandcovery.com/api/v1"
DEFAULT_SANDCOVERY_SLUG = "sandcovery/2x4:cheapest"
SANDCOVERY_MIN_TTL_SECONDS = 60
SANDCOVERY_MAX_TTL_SECONDS = 86_400
_VALID_EGRESS_MODES = ("deny_all", "allow_all")
# Seconds added to the command timeout for the exec HTTP round trip.
EXEC_HTTP_GRACE_SECONDS = 30.0
# Creating a free-pool EC2 sandbox measured ~34 s on 2026-12-12, over the 30 s request budget.
DEFAULT_CREATE_TIMEOUT_SECONDS = 90.0
_REMOTE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SECRET_NAME = "sandbox_backend"
# JSON escaping plus stdout and stderr: allow a generous envelope over the cap.
_RESPONSE_OVERHEAD_BYTES = 65_536


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _output_bytes(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _clip(text: str, limit: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


def _error_kind(exc: BaseException) -> str:
    """Bounded, secret-free label for a remote failure."""

    if isinstance(exc, httpx.HTTPStatusError):
        return f"http {exc.response.status_code}"
    if isinstance(exc, SSRFBlocked):
        return f"SSRFBlocked({exc.rule_id})"
    if isinstance(exc, EgressError) and exc.__cause__ is not None:
        return f"EgressError({type(exc.__cause__).__name__})"
    return type(exc).__name__


def _timed_out(exc: Exception) -> bool:
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in {408, 504}
    cause = exc.__cause__ if isinstance(exc, EgressError) else exc
    return isinstance(cause, (httpx.TimeoutException, TimeoutError))


def _create_timeout_from_env() -> float:
    raw = os.environ.get("SANDCOVERY_CREATE_TIMEOUT_SECONDS", "").strip()
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_CREATE_TIMEOUT_SECONDS
    return value if 1.0 <= value <= 600.0 else DEFAULT_CREATE_TIMEOUT_SECONDS


def remote_id(value: Any, what: str) -> str:
    """Validate a server-assigned id before it is placed in a URL path."""

    if not isinstance(value, str) or value in {".", ".."} or not _REMOTE_ID.fullmatch(value):
        raise ValueError(f"{what} is missing or not path safe")
    return value


def validated_env(spec: SandboxSpec) -> dict[str, str]:
    """Spec env with POSIX-safe names; anything else fails closed."""

    for name in spec.env:
        if not _ENV_NAME.fullmatch(name):
            raise ValueError("env var name is not a POSIX identifier")
    return dict(spec.env)


class _RemoteRunner(SandboxRunner):
    """Shared create, exec, delete lifecycle over the DNS-pinned egress proxy.

    The runner fails closed without touching the network unless both an API key
    and a base URL are present. Any create, exec, or delete failure, including a
    failed cleanup after a successful exec, yields `ok=False`.
    """

    ENV_API_KEY = ""
    ENV_BASE_URLS: tuple[str, ...] = ()
    DEFAULT_BASE_URL = ""

    def __init__(
        self,
        name: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
    ) -> None:
        super().__init__(name)
        raw_key = api_key if api_key is not None else os.environ.get(self.ENV_API_KEY, "")
        if base_url is not None:
            raw_base = base_url
        else:
            raw_base = next(
                (os.environ[env].strip() for env in self.ENV_BASE_URLS if os.environ.get(env, "").strip()),
                self.DEFAULT_BASE_URL,
            )
        self.api_key = raw_key.strip()
        self.base_url = raw_base.strip().rstrip("/")
        self.transport = transport
        self.resolver = resolver or system_resolver
        self.timeout = timeout
        self.ttl_seconds = ttl_seconds

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.base_url)

    # Backend lifecycle hooks -------------------------------------------------

    def _create(self, proxy: EgressProxy, spec: SandboxSpec) -> str:
        """Create the remote sandbox and return its resource URL (validated id embedded)."""
        raise NotImplementedError

    def _exec(
        self, proxy: EgressProxy, resource_url: str, spec: SandboxSpec, command: str
    ) -> dict[str, Any]:
        """Run `command` and return `exit_code`, `stdout`, `stderr` (+ optional flags)."""
        raise NotImplementedError

    def _delete(self, proxy: EgressProxy, resource_url: str) -> None:
        """Destroy the remote sandbox."""
        raise NotImplementedError

    # Shared plumbing --------------------------------------------------------

    def _proxy(self, spec: SandboxSpec) -> EgressProxy:
        vault = SecretVault(env={self.ENV_API_KEY: self.api_key})
        vault.register(
            _SECRET_NAME,
            env_var=self.ENV_API_KEY,
            allowed_origins=[origin_of_url(self.base_url)],
        )
        return EgressProxy(
            vault,
            resolver=self.resolver,
            transport=self.transport,
            timeout=self.timeout,
            max_response_bytes=2 * spec.max_output_bytes + _RESPONSE_OVERHEAD_BYTES,
        )

    def _call(
        self,
        proxy: EgressProxy,
        method: str,
        url: str,
        *,
        body: Any = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        """One authenticated request; returns parsed JSON, or None for an empty body."""

        response = proxy.request(
            method,
            url,
            secret_name=_SECRET_NAME,
            json=body,
            headers={"Accept": "application/json", **(headers or {})},
            timeout=timeout,
        )
        response.raise_for_status()
        if not response.content:
            return None
        return response.json()

    @staticmethod
    def _exec_timeout(spec: SandboxSpec) -> float:
        return float(spec.timeout_s) + EXEC_HTTP_GRACE_SECONDS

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
            validated_env(spec)
            command = bootstrap_command(spec)
            proxy = self._proxy(spec)
        except Exception as exc:
            return self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                error=f"{self.name} payload error: {type(exc).__name__}",
            )
        with proxy:
            return self._lifecycle(proxy, spec, command, started)

    def _lifecycle(
        self, proxy: EgressProxy, spec: SandboxSpec, command: str, started: float
    ) -> SandboxResult:
        resource_url: str | None = None
        stage = "create"
        result: SandboxResult
        cleanup_error: Exception | None = None
        try:
            resource_url = self._create(proxy, spec)
            stage = "exec"
            data = self._exec(proxy, resource_url, spec, command)
            if not isinstance(data, dict):
                raise ValueError("exec reply is not a JSON object")
            result = self._map_exec(spec, data, started)
        except Exception as exc:
            result = self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                timed_out=_timed_out(exc),
                error=f"{self.name} backend error: {stage} {_error_kind(exc)}",
            )
        finally:
            if resource_url is not None:
                try:
                    self._delete(proxy, resource_url)
                except Exception as exc:
                    cleanup_error = exc
                    _log.warning("%s sandbox cleanup failed: %s", self.name, _error_kind(exc))
        if cleanup_error is not None and result.ok:
            # Fail closed: a sandbox we could not destroy is an anomaly.
            return result.model_copy(
                update={
                    "ok": False,
                    "timed_out": _timed_out(cleanup_error),
                    "error": f"{self.name} backend error: cleanup {_error_kind(cleanup_error)}",
                }
            )
        return result

    def _map_exec(
        self,
        spec: SandboxSpec,
        data: dict[str, Any],
        started: float,
    ) -> SandboxResult:
        timed_out = data.get("timed_out", False)
        if not isinstance(timed_out, bool):
            raise ValueError("exec reply timed_out must be a boolean")
        exit_code = data.get("exit_code")
        exit_ok = isinstance(exit_code, int) and not isinstance(exit_code, bool)
        if not exit_ok and not (timed_out and exit_code is None):
            raise ValueError("exec reply missing integer exit_code")
        stdout = data.get("stdout", "")
        stderr = data.get("stderr", "")
        if not isinstance(stdout, str) or not isinstance(stderr, str):
            raise ValueError("exec reply stdout and stderr must be strings")
        truncated = data.get("stdout_truncated", False)
        if not isinstance(truncated, bool):
            raise ValueError("exec reply stdout_truncated must be a boolean")
        duration = _elapsed_ms(started)
        if truncated or _output_bytes(stdout) > spec.max_output_bytes:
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
    """Sandcovery cloud sandbox adapter (REST API v1).

    Lifecycle: `POST /sandboxes` (with `Idempotency-Key`, `slug`, `ttl_seconds`
    and optional egress policy), `POST /sandboxes/{id}/exec`, then always
    `DELETE /sandboxes/{id}`. The TTL is a second line of defense: Sandcovery
    destroys the sandbox even if the delete never arrives.
    """

    ENV_API_KEY = "SANDCOVERY_API_KEY"
    ENV_BASE_URLS = ("SANDCOVERY_BASE_URL",)
    ENV_EGRESS_MODE = "SANDCOVERY_EGRESS_MODE"
    DEFAULT_BASE_URL = DEFAULT_SANDCOVERY_BASE_URL

    def __init__(
        self,
        name: str = "sandcovery",
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        slug: str | None = None,
        egress_mode: str | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
    ) -> None:
        super().__init__(
            name,
            api_key=api_key,
            base_url=base_url,
            transport=transport,
            resolver=resolver,
            timeout=timeout,
            ttl_seconds=ttl_seconds,
        )
        raw_slug = slug if slug is not None else os.environ.get("SANDCOVERY_SLUG", "")
        self.slug = raw_slug.strip() or DEFAULT_SANDCOVERY_SLUG
        raw_egress = egress_mode if egress_mode is not None else os.environ.get(self.ENV_EGRESS_MODE, "")
        self.egress_mode: str | None = raw_egress.strip() or None
        self.create_timeout = _create_timeout_from_env()

    def create_body(self) -> dict[str, Any]:
        ttl = min(SANDCOVERY_MAX_TTL_SECONDS, max(SANDCOVERY_MIN_TTL_SECONDS, int(self.ttl_seconds)))
        if self.egress_mode is not None and self.egress_mode not in _VALID_EGRESS_MODES:
            raise ValueError("unsupported sandcovery egress mode")
        body: dict[str, Any] = {
            "slug": self.slug,
            "ttl_seconds": ttl,
        }
        if self.egress_mode is not None:
            body["egress"] = {"mode": self.egress_mode}
        return body

    def exec_body(self, spec: SandboxSpec, command: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "command": command,
            "timeout_seconds": max(1, math.ceil(spec.timeout_s)),
        }
        env = validated_env(spec)
        if env:
            body["env"] = env
        return body

    def _create(self, proxy: EgressProxy, spec: SandboxSpec) -> str:
        data = self._call(
            proxy,
            "POST",
            f"{self.base_url}/sandboxes",
            body=self.create_body(),
            headers={"Idempotency-Key": str(uuid.uuid4())},
            timeout=self.create_timeout,
        )
        if not isinstance(data, dict):
            raise ValueError("create reply is not a JSON object")
        sandbox_id = remote_id(data.get("id"), "sandbox id")
        provider = data.get("provider")
        if provider is not None and not isinstance(provider, str):
            raise ValueError("create reply provider must be a string")
        _log.info("sandcovery sandbox %s routed to provider %s", sandbox_id, provider or "pending")
        return f"{self.base_url}/sandboxes/{sandbox_id}"

    def _exec(
        self, proxy: EgressProxy, sandbox_url: str, spec: SandboxSpec, command: str
    ) -> dict[str, Any]:
        return self._call(
            proxy,
            "POST",
            f"{sandbox_url}/exec",
            body=self.exec_body(spec, command),
            timeout=self._exec_timeout(spec),
        )

    def _delete(self, proxy: EgressProxy, sandbox_url: str) -> None:
        self._call(proxy, "DELETE", sandbox_url)
