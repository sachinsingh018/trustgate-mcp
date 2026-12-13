"""Bounded runtime bundle shipped into a stock remote sandbox (python:3.12-slim class).

A cloud VM starts with a bare Python and none of TrustGate's code. Each remote
run therefore ships a small in-memory zip holding only the allowlisted,
stdlib-only modules the spec needs (never the checkout, `.env`, or vault
material), plus the stdin payload. The generated POSIX shell line unpacks it in
a fresh temp directory with Python itself (the base64 text reaches it through
the shell's builtin `printf`, never as a program argument) and runs
`python3 -m <module>` there, so the only binaries required in the image are
`sh`, `mktemp`, and `python3`.
"""

from __future__ import annotations

import base64
import io
import json
import shlex
import zipfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from sandbox.base import SandboxSpec

__all__ = ["RUNTIME_MODULES", "ALLOWED_DATASETS", "build_bundle", "bootstrap_command"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STDIN_FILE = ".tg_stdin.json"

# module -> project-relative source files it needs. Every file listed here must
# import only the standard library (plus files in the same tuple).
RUNTIME_MODULES: dict[str, tuple[str, ...]] = {
    "evil_mcp.cli": (
        "evil_mcp/__init__.py",
        "evil_mcp/cli.py",
        "evil_mcp/fixture.py",
        "evil_mcp/modes.py",
        "evil_mcp/workspace.py",
    ),
    "sandbox.replay": ("sandbox/replay.py",),
    "sandbox.mcp_probe": ("sandbox/mcp_probe.py",),
}
# Host `sandbox/__init__.py` pulls in httpx and the runners; the VM gets a marker.
_SYNTHETIC_FILES: dict[str, dict[str, bytes]] = {
    "sandbox.replay": {"sandbox/__init__.py": b'"""Remote runtime: replay only."""\n'},
    "sandbox.mcp_probe": {"sandbox/__init__.py": b'"""Remote runtime: MCP listing probe only."""\n'},
}
# Datasets `sandbox.replay` may read; only the requested case is shipped.
ALLOWED_DATASETS = frozenset({"evals/golden_cases.json"})
# Linux caps one argv string at 128 KiB (MAX_ARG_STRLEN); BoxLite passes the
# whole line as one `sh -c` argument, so stay well under it.
MAX_COMMAND_BYTES = 120_000
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
_EXTRACT = (
    "import base64,io,sys,zipfile;"
    "zipfile.ZipFile(io.BytesIO(base64.b64decode(sys.stdin.read()))).extractall()"
)


@lru_cache(maxsize=None)
def _source(relative: str) -> bytes:
    return (PROJECT_ROOT / relative).read_bytes()


def _dataset_subset(stdin_json: Any) -> tuple[str, bytes] | None:
    """The single requested golden case, at the path `sandbox.replay` will read."""

    if not isinstance(stdin_json, dict) or "dataset" not in stdin_json:
        return None
    dataset = stdin_json.get("dataset")
    if dataset not in ALLOWED_DATASETS:
        raise ValueError("dataset is not allowlisted for remote sandboxes")
    payload = json.loads(_source(dataset).decode("utf-8"))
    cases = payload.get("cases") if isinstance(payload, dict) else None
    if not isinstance(cases, list):
        raise ValueError("dataset has no 'cases' list")
    case_id = stdin_json.get("case_id")
    subset = [case for case in cases if isinstance(case, dict) and case.get("id") == case_id]
    return dataset, json.dumps({"cases": subset}).encode("utf-8")


def build_bundle(spec: SandboxSpec) -> bytes:
    """Deterministic zip of the allowlisted runtime for `spec.module`; unknown modules fail closed."""

    files = RUNTIME_MODULES.get(spec.module)
    if files is None:
        raise ValueError("module is not allowlisted for remote sandboxes")
    entries: dict[str, bytes] = {relative: _source(relative) for relative in files}
    entries.update(_SYNTHETIC_FILES.get(spec.module, {}))
    dataset = _dataset_subset(spec.stdin_json)
    if dataset is not None:
        entries[dataset[0]] = dataset[1]
    if spec.stdin_json is not None:
        entries[STDIN_FILE] = json.dumps(spec.stdin_json).encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, entries[name])
    return buffer.getvalue()


def bootstrap_command(spec: SandboxSpec) -> str:
    """POSIX shell line: unpack the bundle in a fresh temp dir, then run the module there."""

    bundle = base64.b64encode(build_bundle(spec)).decode("ascii")
    run = " ".join(shlex.quote(part) for part in ("python3", "-m", spec.module, *spec.args))
    stdin = shlex.quote(STDIN_FILE) if spec.stdin_json is not None else "/dev/null"
    command = (
        'tg_dir=$(mktemp -d) && cd "$tg_dir"'
        f" && printf %s {shlex.quote(bundle)} | python3 -c {shlex.quote(_EXTRACT)}"
        f" && {run} <{stdin}"
    )
    if len(command.encode("utf-8")) > MAX_COMMAND_BYTES:
        raise ValueError("remote sandbox command exceeds the argument size limit")
    return command
