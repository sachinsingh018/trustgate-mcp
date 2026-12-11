"""Selects the SandboxRunner backend named by SANDBOX_BACKEND."""

from __future__ import annotations

import os

from sandbox.base import SandboxRunner
from sandbox.boxlite import BoxLiteRunner
from sandbox.local import LocalRunner
from sandbox.sandcovery import SandcoveryRunner

__all__ = ["get_runner"]

_BACKENDS: dict[str, type[SandboxRunner]] = {
    "local": LocalRunner,
    "sandcovery": SandcoveryRunner,
    "boxlite": BoxLiteRunner,
}


def get_runner(backend: str | None = None) -> SandboxRunner:
    """Return a fresh runner for `backend`.

    None resolves to SANDBOX_BACKEND, then to "local". Matching is
    case-insensitive; an unknown backend raises ValueError.
    """
    raw = backend if backend is not None else os.environ.get("SANDBOX_BACKEND", "")
    key = (raw or "local").strip().lower()
    runner_type = _BACKENDS.get(key)
    if runner_type is None:
        raise ValueError(f"unknown sandbox backend: {raw}")
    return runner_type()
