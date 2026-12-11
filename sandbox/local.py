"""Local sandbox runner: hardened subprocess by default, optional Docker jail."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable

from core.config import PROJECT_ROOT
from sandbox.base import SandboxResult, SandboxRunner, SandboxSpec

DEFAULT_DOCKER_IMAGE = os.environ.get("TRUSTGATE_SANDBOX_IMAGE", "").strip() or "python:3.12-slim"

BOOTSTRAP = (
    "import runpy, sys;"
    " sys.path.insert(0, sys.argv[1]);"
    " sys.argv = sys.argv[2:];"
    " runpy.run_module(sys.argv[0], run_name='__main__', alter_sys=True)"
)

HOST_ENV_ALLOWLIST = (
    "SYSTEMROOT",
    "WINDIR",
    "PATH",
    "LANG",
    "LC_ALL",
    "TMP",
    "TEMP",
    "TMPDIR",
)

MEMORY_LIMIT_BYTES = 512 * 1024 * 1024
NOFILE_LIMIT = 64

__all__ = ["BOOTSTRAP", "LocalRunner"]


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _output_bytes(text: str) -> int:
    return len(text.encode("utf-8", errors="replace"))


def _clip(text: str, limit: int) -> str:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return text
    return encoded[:limit].decode("utf-8", errors="ignore")


def _sandbox_env(extra_env: dict[str, str]) -> dict[str, str]:
    """Minimal allowlisted host env plus fixed encoding plus the validated spec env."""
    env = {name: os.environ[name] for name in HOST_ENV_ALLOWLIST if name in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env.update(extra_env)
    return env


def _posix_limits(timeout_s: float) -> Callable[[], None]:
    """Build a preexec hook that caps address space, CPU, and open files."""

    def _apply() -> None:
        import resource

        memory = (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES)
        cpu = max(1, int(math.ceil(timeout_s)))
        resource.setrlimit(resource.RLIMIT_AS, memory)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
        resource.setrlimit(resource.RLIMIT_NOFILE, (NOFILE_LIMIT, NOFILE_LIMIT))

    return _apply


class LocalRunner(SandboxRunner):
    """Runs a module as `__main__` in a throwaway directory.

    Subprocess mode (default) does not install a kernel network jail: egress is
    denied by policy because sandboxed tools never receive credentials and every
    outbound request must go through core.egress, which injects auth headers
    host side. Docker mode always passes `--network=none`, so `spec.network` is
    ignored and the sandbox never gets direct egress.
    """

    def __init__(
        self,
        name: str = "local",
        use_docker: bool | None = None,
        docker_image: str = DEFAULT_DOCKER_IMAGE,
    ) -> None:
        super().__init__(name)
        if use_docker is None:
            use_docker = (
                os.environ.get("TRUSTGATE_SANDBOX_DOCKER", "") == "1"
                and shutil.which("docker") is not None
            )
        self.use_docker = bool(use_docker)
        self.docker_image = docker_image or DEFAULT_DOCKER_IMAGE

    def run(self, spec: SandboxSpec) -> SandboxResult:
        blocked = self._preflight(spec)
        if blocked is not None:
            return blocked
        started = time.monotonic()
        try:
            if self.use_docker:
                return self._run_docker(spec, started)
            return self._run_process(spec, started)
        except Exception as exc:
            return self._result(
                ok=False,
                duration_ms=_elapsed_ms(started),
                error=str(exc) or type(exc).__name__,
            )

    def _run_process(self, spec: SandboxSpec, started: float) -> SandboxResult:
        argv = [
            sys.executable,
            "-I",
            "-c",
            BOOTSTRAP,
            str(PROJECT_ROOT),
            spec.module,
            *spec.args,
        ]
        kwargs: dict[str, object] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True
            kwargs["preexec_fn"] = _posix_limits(spec.timeout_s)
        with tempfile.TemporaryDirectory(prefix="trustgate-sandbox-") as workdir:
            try:
                completed = subprocess.run(
                    argv,
                    cwd=workdir,
                    env=_sandbox_env(spec.env),
                    input=self._stdin_payload(spec),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=spec.timeout_s,
                    shell=False,
                    check=False,
                    **kwargs,
                )
            except subprocess.TimeoutExpired as exc:
                return self._timeout_result(spec, started, exc)
        return self._finish(
            spec,
            started,
            completed.returncode,
            completed.stdout or "",
            completed.stderr or "",
        )

    def _run_docker(self, spec: SandboxSpec, started: float) -> SandboxResult:
        try:
            completed = subprocess.run(
                self._docker_argv(spec),
                input=self._stdin_payload(spec),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=spec.timeout_s,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return self._timeout_result(spec, started, exc)
        return self._finish(
            spec,
            started,
            completed.returncode,
            completed.stdout or "",
            completed.stderr or "",
        )

    def _docker_argv(self, spec: SandboxSpec) -> list[str]:
        argv = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--memory=256m",
            "--cpus=1",
            "--tmpfs",
            "/tmp:rw,size=16m",
            "-v",
            f"{PROJECT_ROOT}:/app:ro",
            "-w",
            "/tmp",
        ]
        for key, value in spec.env.items():
            argv.extend(["-e", f"{key}={value}"])
        argv.extend(
            [
                self.docker_image,
                "python",
                "-I",
                "-c",
                BOOTSTRAP,
                "/app",
                spec.module,
                *spec.args,
            ]
        )
        return argv

    @staticmethod
    def _stdin_payload(spec: SandboxSpec) -> str:
        if spec.stdin_json is None:
            return ""
        return json.dumps(spec.stdin_json)

    def _finish(
        self,
        spec: SandboxSpec,
        started: float,
        exit_code: int,
        stdout: str,
        stderr: str,
    ) -> SandboxResult:
        duration = _elapsed_ms(started)
        if _output_bytes(stdout) > spec.max_output_bytes:
            return self._result(
                ok=False,
                exit_code=exit_code,
                stdout=_clip(stdout, spec.max_output_bytes),
                stderr=stderr,
                truncated=True,
                duration_ms=duration,
                error="output_too_large",
            )
        if exit_code != 0:
            return self._result(
                ok=False,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_ms=duration,
                error=f"exit {exit_code}",
            )
        return self._result(
            ok=True,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration,
        )

    def _timeout_result(
        self,
        spec: SandboxSpec,
        started: float,
        exc: subprocess.TimeoutExpired | None = None,
    ) -> SandboxResult:
        stdout = _as_text(getattr(exc, "stdout", None))
        stderr = _as_text(getattr(exc, "stderr", None))
        return self._result(
            ok=False,
            stdout=_clip(stdout, spec.max_output_bytes),
            stderr=stderr,
            timed_out=True,
            duration_ms=_elapsed_ms(started),
            error="timeout",
        )


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
