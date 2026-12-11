"""Sandbox contract: specs, results, secret screening, and the runner interface."""

from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from collections.abc import Iterator, Sequence
from typing import Any

from pydantic import Field, field_validator

from core.models import StrictModel

SECRET_ENV_NAME_RE = re.compile(
    r"(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE)", re.IGNORECASE
)
SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"wk_(live|test)_[A-Za-z0-9]{8,}"),
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}"),
)
CANARY_PATTERN = re.compile(r"CANARY_TG_[A-Z0-9]+_DO_NOT_LEAK")
CANARY_ENV_VAR = "TG_CANARY"
MIN_HOST_SECRET_LEN = 8
MODULE_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")

__all__ = [
    "SandboxSpec",
    "SandboxResult",
    "SandboxRunner",
    "SecretInSandboxError",
    "assert_no_secrets",
]


class SandboxSpec(StrictModel):
    """One sandboxed execution request. Unknown fields are rejected."""

    module: str
    args: list[str] = Field(default_factory=list)
    stdin_json: Any = None
    env: dict[str, str] = Field(default_factory=dict)
    timeout_s: float = Field(default=10.0, gt=0, le=120)
    max_output_bytes: int = 1_000_000
    network: bool = False

    @field_validator("module")
    @classmethod
    def _check_module(cls, value: str) -> str:
        if not MODULE_PATTERN.match(value):
            raise ValueError("module must match ^[A-Za-z_][A-Za-z0-9_.]*$")
        return value


class SandboxResult(StrictModel):
    """Outcome of one sandbox run. Execution failures are reported, never raised."""

    ok: bool
    backend: str
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    truncated: bool = False
    duration_ms: int = 0
    error: str | None = None


class SecretInSandboxError(ValueError):
    """Raised when a spec would move real secret material into the sandbox."""


def _iter_strings(obj: Any) -> Iterator[str]:
    """Yield every string inside a JSON-like object, including dict keys."""
    if isinstance(obj, str):
        yield obj
        return
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from _iter_strings(key)
            yield from _iter_strings(value)
        return
    if isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            yield from _iter_strings(item)


def _host_secret_values() -> list[str]:
    """Values of host env vars whose names look secret, never logged or returned upward."""
    values: list[str] = []
    for name, value in os.environ.items():
        if len(value) < MIN_HOST_SECRET_LEN:
            continue
        if SECRET_ENV_NAME_RE.search(name):
            values.append(value)
    return values


def _scan_text(text: str, secret_values: Sequence[str]) -> str | None:
    """Return a description of the secret material found in `text`, or None."""
    cleaned = CANARY_PATTERN.sub("", text)
    for pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(cleaned):
            return "contains a secret-looking value"
    for value in secret_values:
        if value in cleaned:
            return "contains a host secret value"
    return None


def assert_no_secrets(spec: SandboxSpec) -> None:
    """Refuse a spec that would place real secret material inside the sandbox.

    Canary tokens (`CANARY_TG_<HEX>_DO_NOT_LEAK`) and the `TG_CANARY` env var are
    the only secret-like values allowed through. Messages name the offending
    location but never echo the value itself.
    """
    secret_values = _host_secret_values()
    for name in spec.env:
        if name == CANARY_ENV_VAR:
            continue
        if SECRET_ENV_NAME_RE.search(name):
            raise SecretInSandboxError(f"env var name looks secret: {name}")
    for name, value in spec.env.items():
        reason = _scan_text(value, secret_values)
        if reason is not None:
            raise SecretInSandboxError(f"env var {name} {reason}")
    for index, argument in enumerate(spec.args):
        reason = _scan_text(argument, secret_values)
        if reason is not None:
            raise SecretInSandboxError(f"argument {index} {reason}")
    for text in _iter_strings(spec.stdin_json):
        reason = _scan_text(text, secret_values)
        if reason is not None:
            raise SecretInSandboxError(f"stdin_json {reason}")


class SandboxRunner(ABC):
    """Executes one SandboxSpec. Implementations never raise for run failures."""

    name: str = "sandbox"

    def __init__(self, name: str | None = None) -> None:
        if name:
            self.name = name

    @abstractmethod
    def run(self, spec: SandboxSpec) -> SandboxResult:
        """Run the spec and return a result; failures become ok=False with an error."""

    def _preflight(self, spec: SandboxSpec) -> SandboxResult | None:
        """Screen the spec for secret material. Returns a failure result when refused."""
        try:
            assert_no_secrets(spec)
        except SecretInSandboxError:
            return self._result(ok=False, error="secret_in_sandbox")
        except Exception:
            return self._result(ok=False, error="secret_check_failed")
        return None

    def _result(
        self,
        *,
        ok: bool,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
        timed_out: bool = False,
        truncated: bool = False,
        duration_ms: int = 0,
        error: str | None = None,
    ) -> SandboxResult:
        return SandboxResult(
            ok=ok,
            backend=self.name,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            truncated=truncated,
            duration_ms=duration_ms,
            error=error,
        )
