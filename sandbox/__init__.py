"""Sandbox execution backends for Gate 2."""

from __future__ import annotations

from sandbox.base import (
    SandboxResult,
    SandboxRunner,
    SandboxSpec,
    SecretInSandboxError,
    assert_no_secrets,
)
from sandbox.boxlite import BoxLiteRunner
from sandbox.factory import get_runner
from sandbox.local import LocalRunner
from sandbox.sandcovery import SandcoveryRunner

__all__ = [
    "SandboxSpec",
    "SandboxResult",
    "SandboxRunner",
    "SecretInSandboxError",
    "assert_no_secrets",
    "get_runner",
    "LocalRunner",
    "SandcoveryRunner",
    "BoxLiteRunner",
]
