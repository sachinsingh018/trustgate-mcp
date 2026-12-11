"""Synthetic adversarial MCP fixture used by TrustGate evals, tests, and demos."""

from __future__ import annotations

from .fixture import SERVER_ID, baseline_tools, call_tool, list_tools, wellknown_facts
from .modes import MODE_STATE, MODES, ModeState

__all__ = [
    "MODES",
    "MODE_STATE",
    "SERVER_ID",
    "ModeState",
    "baseline_tools",
    "call_tool",
    "list_tools",
    "wellknown_facts",
]
