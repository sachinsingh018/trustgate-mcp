"""BoxLite Cloud microVM sandbox adapter (REST `/v1/boxes` lifecycle).

Lifecycle per run, all through the DNS-pinned egress proxy with
`Authorization: Bearer <BOXLITE_API_KEY>` attached host-side:

1. Routing slot: `BOXLITE_PATH_PREFIX`, else `GET /v1/me` -> `path_prefix`
   (empty means the deployment uses no slot).
2. `POST /v1/{prefix}/boxes` with image, `cpus`, `memory_mib`, and outbound
   networking disabled. The one exception is opt-in: a runner built with
   `allow_net` hosts and a spec with `network=True` get outbound access to
   exactly those hosts (BoxLite sinkholes every other name). No `secrets` are
   ever attached to the box: credentials stay with the host egress proxy.
3. `POST /v1/{prefix}/boxes/{box_id}/exec` with `sync: true`.
4. `DELETE /v1/{prefix}/boxes/{box_id}?force=true`, always, in `finally`.

No local KVM or BoxLite SDK is required.
"""

from __future__ import annotations

import os
import re
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx

from core.egress import EgressProxy
from sandbox.base import SandboxSpec
from sandbox.sandcovery import _RemoteRunner, remote_id, validated_env

# BoxLite allows 6 box image pulls per 60 s per organization and answers 429 with
# Retry-After. One short wait beats a paused verdict; longer waits still fail closed.
MAX_RATE_LIMIT_WAIT_SECONDS = 30.0


def _short_retry_after(exc: httpx.HTTPStatusError) -> float | None:
    if exc.response.status_code != 429:
        return None
    try:
        wait = float(exc.response.headers.get("retry-after", ""))
    except ValueError:
        return None
    return wait if 0 <= wait <= MAX_RATE_LIMIT_WAIT_SECONDS else None

__all__ = ["BoxLiteRunner", "DEFAULT_BOXLITE_BASE_URL", "DEFAULT_VM_IMAGE"]

DEFAULT_BOXLITE_BASE_URL = "https://api.boxlite.ai"
DEFAULT_VM_IMAGE = "python:3.12-slim"
VM_CPUS = 1
VM_MEMORY_MIB = 256
# BoxLite sync exec accepts 0.1..300 seconds and 1 KiB..10 MiB per stream.
SYNC_EXEC_MAX_TIMEOUT_SECONDS = 300.0
SYNC_EXEC_MIN_OUTPUT_BYTES = 1024
SYNC_EXEC_MAX_OUTPUT_BYTES = 10_485_760
_PREFIX = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")
MAX_ALLOW_NET_HOSTS = 8


def _allow_net(hosts: tuple[str, ...]) -> tuple[str, ...]:
    """Validate an egress allowlist: plain DNS names only, no IPs, wildcards or ports."""

    if len(hosts) > MAX_ALLOW_NET_HOSTS:
        raise ValueError("boxlite allow_net has too many hosts")
    cleaned = tuple(host.strip().lower() for host in hosts)
    for host in cleaned:
        if not _HOSTNAME.fullmatch(host):
            raise ValueError("boxlite allow_net entries must be DNS host names")
    return cleaned


def _prefix(value: Any) -> str:
    """Validate an opaque routing slot; empty or None means no slot."""

    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("boxlite path_prefix must be a string")
    text = value.strip().strip("/")
    if not text:
        return ""
    if len(text) > 128 or not _PREFIX.fullmatch(text) or ".." in text.split("/"):
        raise ValueError("boxlite path_prefix is not path safe")
    return text


class BoxLiteRunner(_RemoteRunner):
    """BoxLite Cloud microVM adapter over the `/v1/boxes` REST API."""

    ENV_API_KEY = "BOXLITE_API_KEY"
    ENV_BASE_URLS = ("BOXLITE_BASE_URL", "BOXLITE_REST_URL")
    DEFAULT_BASE_URL = DEFAULT_BOXLITE_BASE_URL

    def __init__(
        self,
        name: str = "boxlite",
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        path_prefix: str | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
        image: str = DEFAULT_VM_IMAGE,
        allow_net: tuple[str, ...] = (),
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
        # The REST root is `{host}/v1`; accept a base URL given with or without it.
        if self.base_url.endswith("/v1"):
            self.base_url = self.base_url[: -len("/v1")]
        raw_prefix = path_prefix if path_prefix is not None else os.environ.get("BOXLITE_PATH_PREFIX")
        self.path_prefix: str | None = None if raw_prefix is None or not raw_prefix.strip() else raw_prefix
        self.image = image
        self.allow_net = _allow_net(allow_net)

    def create_body(self, spec: SandboxSpec) -> dict[str, Any]:
        # Outbound stays off unless the runner names hosts AND the spec asks for network.
        outbound: dict[str, Any] = {"mode": "disabled"}
        if spec.network and self.allow_net:
            outbound = {"mode": "enabled", "allow_net": list(self.allow_net)}
        return {
            "image": self.image,
            "cpus": VM_CPUS,
            "memory_mib": VM_MEMORY_MIB,
            "network": {
                "outbound": outbound,
                "inbound": {"mode": "disabled"},
            },
        }

    def exec_body(self, spec: SandboxSpec, command: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "command": "sh",
            "args": ["-c", command],
            "timeout_seconds": min(SYNC_EXEC_MAX_TIMEOUT_SECONDS, float(spec.timeout_s)),
            "sync": True,
            "max_output_bytes": min(
                SYNC_EXEC_MAX_OUTPUT_BYTES,
                max(SYNC_EXEC_MIN_OUTPUT_BYTES, int(spec.max_output_bytes) + 1),
            ),
        }
        env = validated_env(spec)
        if env:
            body["env"] = env
        return body

    def _boxes_url(self, prefix: str) -> str:
        return f"{self.base_url}/v1/{prefix}/boxes" if prefix else f"{self.base_url}/v1/boxes"

    def _resolve_prefix(self, proxy: EgressProxy) -> str:
        if self.path_prefix is not None:
            return _prefix(self.path_prefix)
        principal = self._call(proxy, "GET", f"{self.base_url}/v1/me")
        if not isinstance(principal, dict):
            raise ValueError("boxlite principal is not a JSON object")
        return _prefix(principal.get("path_prefix"))

    def _create(self, proxy: EgressProxy, spec: SandboxSpec) -> str:
        boxes = self._boxes_url(self._resolve_prefix(proxy))
        body = self.create_body(spec)
        try:
            data = self._call(proxy, "POST", boxes, body=body, headers={"Idempotency-Key": str(uuid.uuid4())})
        except httpx.HTTPStatusError as exc:
            wait = _short_retry_after(exc)
            if wait is None:
                raise
            time.sleep(wait)
            data = self._call(proxy, "POST", boxes, body=body, headers={"Idempotency-Key": str(uuid.uuid4())})
        if not isinstance(data, dict):
            raise ValueError("create reply is not a JSON object")
        return f"{boxes}/{remote_id(data.get('box_id'), 'box id')}"

    def _exec(
        self, proxy: EgressProxy, box_url: str, spec: SandboxSpec, command: str
    ) -> dict[str, Any]:
        try:
            return self._call(
                proxy,
                "POST",
                f"{box_url}/exec",
                body=self.exec_body(spec, command),
                timeout=self._exec_timeout(spec),
            )
        except httpx.HTTPStatusError as exc:
            # 408: the sync deadline passed and BoxLite killed the command.
            if exc.response.status_code == 408:
                return {"exit_code": None, "stdout": "", "stderr": "", "timed_out": True}
            raise

    def _delete(self, proxy: EgressProxy, box_url: str) -> None:
        self._call(proxy, "DELETE", f"{box_url}?force=true")
