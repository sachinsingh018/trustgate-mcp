"""Replay a JSON envelope from stdin: emit `output` or a simulated case output."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

__all__ = ["main"]


def _project_root() -> Path:
    """Project root: sys.path[0] as set by the sandbox bootstrap, else this package's parent."""
    candidate = sys.path[0] if sys.path and sys.path[0] else ""
    if candidate:
        root = Path(candidate).resolve()
        if root.is_dir():
            return root
    return Path(__file__).resolve().parent.parent


def _resolve_dataset(raw: Any) -> Path:
    """Resolve a dataset path under the project root, refusing traversal and non-JSON files."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("dataset must be a non-empty string")
    relative = Path(raw)
    if relative.is_absolute() or relative.anchor:
        raise ValueError("dataset must be relative to the project root")
    if any(part == ".." for part in relative.parts):
        raise ValueError("dataset may not contain '..' segments")
    if relative.suffix.lower() != ".json":
        raise ValueError("dataset must be a .json file")
    root = _project_root()
    target = (root / relative).resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise ValueError("dataset resolves outside the project root") from None
    return target


def _case_output(request: dict[str, Any]) -> Any:
    """Load a golden case and return its simulated output, produced inside the sandbox."""
    case_id = request.get("case_id")
    if not isinstance(case_id, str) or not case_id:
        raise ValueError("case_id must be a non-empty string")
    dataset = _resolve_dataset(request.get("dataset"))
    payload = json.loads(dataset.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("dataset must be a JSON object")
    cases = payload.get("cases")
    if not isinstance(cases, list):
        raise ValueError("dataset has no 'cases' list")
    for case in cases:
        if isinstance(case, dict) and case.get("id") == case_id:
            inputs = case["input"]
            if not isinstance(inputs, dict) or "simulated_output" not in inputs:
                raise ValueError(f"case {case_id} has no simulated_output")
            return inputs["simulated_output"]
    raise ValueError(f"case not found: {case_id}")


def main() -> int:
    """Read one JSON request from stdin and write json.dumps(value) on stdout."""
    try:
        request = json.loads(sys.stdin.read())
        if not isinstance(request, dict):
            raise ValueError("stdin must be a JSON object")
        if "output" in request:
            value = request["output"]
        else:
            value = _case_output(request)
    except Exception as exc:
        sys.stderr.write(f"replay: error: {exc}\n")
        return 2
    sys.stdout.write(json.dumps(value))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
