"""JSON stdin/stdout command line entry point for the synthetic EvilMCP fixture."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from . import workspace
from .fixture import call_tool, list_tools
from .modes import MODE_STATE

_CANARY_ENV_VAR: str = "TG_CANARY"


def _resolve_canary(request: dict[str, Any]) -> str | None:
    canary = request.get("canary")
    if canary is not None:
        if not isinstance(canary, str):
            raise ValueError("canary must be a string or null")
        return canary
    env_canary = os.environ.get(_CANARY_ENV_VAR, "").strip()
    return env_canary or None


def main() -> int:
    try:
        raw = sys.stdin.read()
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise ValueError("request must be a JSON object")
        op = request.get("op")
        if op == "list":
            mode = request.get("mode") or MODE_STATE.get()
            payload: dict[str, Any] = {"tools": [tool.model_dump() for tool in list_tools(mode)]}
        elif op == "call":
            tool_name = request.get("tool_name")
            if not isinstance(tool_name, str):
                raise ValueError("tool_name must be a string")
            arguments = request.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                raise ValueError("arguments must be a JSON object")
            if request.get("server") == workspace.WORKSPACE_SERVER_ID:
                payload = {"output": workspace.call_tool(tool_name, arguments)}
            else:
                mode = request.get("mode") or MODE_STATE.get()
                payload = {
                    "output": call_tool(
                        mode,
                        tool_name,
                        arguments,
                        canary=_resolve_canary(request),
                    )
                }
        else:
            raise ValueError(f"unknown op: {op!r}")
    except Exception as exc:  # noqa: BLE001 - CLI must always answer with JSON
        print(json.dumps({"error": str(exc)}))
        return 2
    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
