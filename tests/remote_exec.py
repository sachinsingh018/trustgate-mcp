"""Mock sandbox clouds for tests, including one that really executes exec commands.

`executing_sandcovery_cloud` / `executing_boxlite_cloud` run each received
command with `sh` in an empty temp directory against a bare interpreter:
`python3` is a shell function for `sys.executable -S -E`, so no site-packages
(no pydantic, httpx, or TrustGate checkout) and no PYTHON* env vars are visible.
That is the closest local stand-in for a stock `python:3.12-slim` VM.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

import httpx

SH = shutil.which("sh")
SBX_ID = "sbx_01JTEST"
BOX_ID = "01HJK4TNRPQSXYZ8WM6NCVT9R5"
PINNED_IP = "93.184.216.34"
_PASSTHROUGH_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC")

Route = tuple[int, object] | Callable[[httpx.Request], httpx.Response]


class FakeCloud:
    """Mock sandbox cloud keyed by (method, path); records every request."""

    def __init__(self, routes: dict[tuple[str, str], Route]) -> None:
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        route = self.routes.get((request.method, request.url.path))
        if route is None:
            return httpx.Response(404, json={"error": "no route"})
        if callable(route):
            return route(request)
        status, body = route
        if body is None:
            return httpx.Response(status)
        return httpx.Response(status, json=body)

    @property
    def calls(self) -> list[tuple[str, str]]:
        return [(request.method, request.url.path) for request in self.requests]

    def json_body(self, index: int) -> dict[str, object]:
        return json.loads(self.requests[index].content.decode("utf-8"))


def pinned(host: str) -> list[str]:
    return [PINNED_IP]


def run_in_bare_python(command: str, env: dict[str, str], timeout: float) -> dict[str, object]:
    """Execute a generated sandbox command the way a stock VM shell would."""

    if SH is None:
        raise RuntimeError("sh is required to execute remote sandbox commands")
    interpreter = shlex.quote(Path(sys.executable).as_posix())
    prelude = f'python3() {{ {interpreter} -S -E "$@"; }}; '
    with tempfile.TemporaryDirectory() as scratch:
        child_env = {name: os.environ[name] for name in _PASSTHROUGH_ENV if name in os.environ}
        child_env["TMPDIR"] = Path(scratch).as_posix()
        child_env.update(env)
        # Script file instead of `sh -c <argv>`: Windows argv quoting into Git's
        # sh mangles long quoted strings, which a Linux VM never does.
        script = Path(scratch) / "exec.sh"
        script.write_text(prelude + command + "\n", encoding="utf-8", newline="\n")
        started = time.monotonic()
        completed = subprocess.run(
            [SH, script.name],
            cwd=scratch,
            env=child_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
        )
    return {
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def executing_sandcovery_cloud() -> FakeCloud:
    def exec_route(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        reply = run_in_bare_python(body["command"], body.get("env") or {}, body["timeout_seconds"])
        return httpx.Response(200, json=reply)

    return FakeCloud(
        {
            ("POST", "/api/v1/sandboxes"): (201, {"id": SBX_ID, "provider": "e2b", "status": "running"}),
            ("POST", f"/api/v1/sandboxes/{SBX_ID}/exec"): exec_route,
            ("DELETE", f"/api/v1/sandboxes/{SBX_ID}"): (200, {"id": SBX_ID, "status": "destroyed"}),
        }
    )


def executing_boxlite_cloud() -> FakeCloud:
    def exec_route(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["command"] == "sh" and body["args"][0] == "-c"
        reply = run_in_bare_python(body["args"][1], body.get("env") or {}, body["timeout_seconds"])
        reply.update({"stdout_truncated": False, "stderr_truncated": False})
        return httpx.Response(200, json=reply)

    return FakeCloud(
        {
            ("GET", "/v1/me"): (200, {"sub": "sa_1", "principal_type": "service_account", "scopes": []}),
            ("POST", "/v1/boxes"): (201, {"box_id": BOX_ID, "status": "configured"}),
            ("POST", f"/v1/boxes/{BOX_ID}/exec"): exec_route,
            ("DELETE", f"/v1/boxes/{BOX_ID}"): (204, None),
        }
    )
