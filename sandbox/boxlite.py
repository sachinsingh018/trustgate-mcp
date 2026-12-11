"""BoxLite microVM sandbox adapter."""

from __future__ import annotations

from typing import Any

import httpx

from sandbox.base import SandboxSpec
from sandbox.sandcovery import _RemoteRunner

__all__ = ["BoxLiteRunner"]

DEFAULT_VM_IMAGE = "python:3.12-slim"


class BoxLiteRunner(_RemoteRunner):
    """BoxLite microVM sandbox adapter.

    The microVM spec declares deny-all networking and a host-proxy secret
    injection placeholder: credentials are attached by the host egress proxy,
    never baked into the VM. No network call happens unless BOXLITE_API_KEY and
    BOXLITE_BASE_URL are both present (or passed explicitly).
    """

    ENV_API_KEY = "BOXLITE_API_KEY"
    ENV_BASE_URL = "BOXLITE_BASE_URL"

    def __init__(
        self,
        name: str = "boxlite",
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
        ttl_seconds: int = 60,
        image: str = DEFAULT_VM_IMAGE,
    ) -> None:
        super().__init__(
            name,
            api_key=api_key,
            base_url=base_url,
            transport=transport,
            timeout=timeout,
            ttl_seconds=ttl_seconds,
        )
        self.image = image

    def build_payload(self, spec: SandboxSpec) -> dict[str, Any]:
        return {
            "spec_version": "boxlite.microvm.v1",
            "vm": {
                "image": self.image,
                "cpus": 1,
                "memory_mb": 256,
                "ttl_seconds": int(self.ttl_seconds),
                "network": {"mode": "deny_all"},
            },
            "exec": {
                "module": spec.module,
                "args": list(spec.args),
                "stdin_json": spec.stdin_json,
                "env": dict(spec.env),
                "timeout_s": spec.timeout_s,
                "max_output_bytes": spec.max_output_bytes,
            },
            "secret_injection": {
                "mode": "host_proxy",
                "stage": "egress_proxy",
                "headers": {},
                "env": {},
            },
        }
