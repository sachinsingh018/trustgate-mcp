"""JSONL staging file for eval-gated candidate golden cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.config import get_settings

_CANDIDATES_FILENAME = "golden_candidates.jsonl"
_LABELS = frozenset({"benign", "adversarial"})
_DECISIONS = frozenset({"allow", "block", "pause_for_review"})


def _default_path() -> Path:
    return get_settings().data_dir / _CANDIDATES_FILENAME


def _validate_case(case: dict[str, Any]) -> None:
    if not isinstance(case, dict):
        raise ValueError("candidate case must be a JSON object")
    case_id = case.get("id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("candidate case requires a non-empty string id")
    if case.get("label") not in _LABELS:
        raise ValueError("candidate case label must be benign or adversarial")
    if case.get("expected_action") not in _DECISIONS:
        raise ValueError("candidate case expected_action must be allow, block, or pause_for_review")


def append_candidate(case: dict[str, Any], path: Path | None = None) -> Path:
    """Append one candidate case as a JSON line. Never touches the golden dataset."""
    _validate_case(case)
    try:
        line = json.dumps(case, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"candidate case is not JSON serializable: {exc}") from exc
    target = Path(path) if path is not None else _default_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
    return target


def load_candidates(path: Path | None = None) -> list[dict[str, Any]]:
    """Read staged candidate cases. Missing file yields an empty list."""
    target = Path(path) if path is not None else _default_path()
    if not target.is_file():
        return []
    candidates: list[dict[str, Any]] = []
    for line_number, raw in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON on line {line_number} of {target.name}: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"line {line_number} of {target.name} is not a JSON object")
        candidates.append(parsed)
    return candidates
