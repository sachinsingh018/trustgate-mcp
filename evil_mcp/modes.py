"""Toggleable adversarial modes for the synthetic EvilMCP fixture."""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

MODES: tuple[str, ...] = (
    "clean",
    "rug_pull",
    "prompt_injection",
    "canary_exfil",
    "shadow_tool",
    "ssrf_metadata",
)
DEFAULT_MODE: str = "clean"
_MODE_ENV_VAR: str = "EVIL_MCP_MODE"


def _validate_mode(mode: str) -> str:
    if mode not in MODES:
        raise ValueError(f"unknown evil-mcp mode: {mode!r}")
    return mode


class ModeState:
    """Thread-safe holder for the active fixture mode."""

    def __init__(self, mode: str | None = None) -> None:
        if mode is None:
            env_mode = os.environ.get(_MODE_ENV_VAR, "").strip()
            mode = env_mode if env_mode in MODES else DEFAULT_MODE
        self._lock = threading.Lock()
        self._mode = _validate_mode(mode)
        # Per-instance override so one in-process caller can borrow a mode without
        # changing what every other request observes.
        self._override: ContextVar[str | None] = ContextVar(
            f"evil_mcp_mode_override_{id(self)}", default=None
        )

    def get(self) -> str:
        override = self._override.get()
        if override is not None:
            return override
        with self._lock:
            return self._mode

    @contextmanager
    def scoped(self, mode: str) -> Iterator[None]:
        """Borrow `mode` for this context only; the global mode is never touched."""

        token = self._override.set(_validate_mode(mode))
        try:
            yield
        finally:
            self._override.reset(token)

    def set(self, mode: str) -> str:
        _validate_mode(mode)
        with self._lock:
            self._mode = mode
            return self._mode


MODE_STATE: ModeState = ModeState()
