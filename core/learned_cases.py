"""Learned eval cases taught by human decisions, stored beside the golden set.

Learned cases share the golden per-case shape so they can be promoted later.
The golden dataset itself is never written by this module.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from core.config import PROJECT_ROOT

DEFAULT_LEARNED_CASES_PATH: Path = PROJECT_ROOT / "evals" / "learned_cases.json"

_GOLDEN_FILENAME = "golden_cases.json"
_VERSION = "1"
_TOP_LEVEL_KEYS = frozenset({"version", "cases"})
_LABELS = frozenset({"benign", "adversarial"})
_DECISIONS = frozenset({"allow", "block", "pause_for_review"})
_REQUIRED_STR_KEYS = ("id", "category", "owasp_threat", "description")

_LOCK = threading.Lock()


def _refuse_golden(path: Path) -> None:
    if path.name == _GOLDEN_FILENAME:
        raise ValueError("learned cases must never be written to or read as the golden dataset")


def _validate_case(case: dict[str, Any]) -> None:
    """Enforce the golden per-case shape so learned cases can be promoted unchanged."""
    if not isinstance(case, dict):
        raise ValueError("learned case must be a JSON object")
    for key in _REQUIRED_STR_KEYS:
        value = case.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"learned case requires a non-empty string {key}")
    if case.get("label") not in _LABELS:
        raise ValueError("learned case label must be benign or adversarial")
    if case.get("expected_action") not in _DECISIONS:
        raise ValueError("learned case expected_action must be allow, block, or pause_for_review")
    if not isinstance(case.get("input"), dict):
        raise ValueError("learned case input must be a JSON object")
    expected_rules = case.get("expected_rules")
    if not isinstance(expected_rules, list) or not all(isinstance(rule, str) for rule in expected_rules):
        raise ValueError("learned case expected_rules must be a list of rule ids")


def _read_document(path: Path) -> dict[str, Any]:
    """Return the parsed file, or an empty document when missing; corrupt files raise."""
    if not path.is_file():
        return {"version": _VERSION, "cases": []}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"learned cases file {path.name} is unreadable or not valid JSON") from exc
    if not isinstance(document, dict) or set(document) != _TOP_LEVEL_KEYS:
        raise ValueError(f"learned cases file {path.name} has an unexpected shape")
    if document["version"] != _VERSION or not isinstance(document["cases"], list):
        raise ValueError(f"learned cases file {path.name} has an unsupported version or cases")
    for entry in document["cases"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise ValueError(f"learned cases file {path.name} contains a case without a string id")
    return document


def _atomic_write(path: Path, document: dict[str, Any]) -> None:
    try:
        payload = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise ValueError(f"learned case is not JSON serializable: {exc}") from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def append_learned_case(case: dict[str, Any], *, path: Path) -> bool:
    """Append a case. Returns False when a case with the same id already exists."""
    target = Path(path)
    _refuse_golden(target)
    _validate_case(case)
    with _LOCK:
        document = _read_document(target)
        cases: list[dict[str, Any]] = document["cases"]
        if any(entry["id"] == case["id"] for entry in cases):
            return False
        cases.append(case)
        _atomic_write(target, {"version": _VERSION, "cases": cases})
        return True


def load_learned_cases(path: Path) -> list[dict[str, Any]]:
    """Return every learned case in file order; a missing file yields an empty list."""
    target = Path(path)
    _refuse_golden(target)
    with _LOCK:
        return list(_read_document(target)["cases"])
