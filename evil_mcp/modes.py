"""Toggleable adversarial modes for the synthetic EvilMCP fixture."""

from __future__ import annotations

import os
import threading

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

    def get(self) -> str:
        with self._lock:
            return self._mode

    def set(self, mode: str) -> str:
        _validate_mode(mode)
        with self._lock:
            self._mode = mode
            return self._mode


MODE_STATE: ModeState = ModeState()
