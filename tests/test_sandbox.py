"""Sandbox contract tests: selection, secret screening, execution, and remote adapters."""

from __future__ import annotations

import base64
import io
import json
import shlex
import uuid
import zipfile

import httpx
import pytest
from pydantic import ValidationError

from sandbox import (
    BoxLiteRunner,
    LocalRunner,
    SandcoveryRunner,
    SandboxSpec,
    SecretInSandboxError,
    assert_no_secrets,
    get_runner,
)
from sandbox.boxlite import DEFAULT_BOXLITE_BASE_URL
from sandbox.local import _sandbox_env
from sandbox.sandcovery import DEFAULT_SANDCOVERY_BASE_URL, DEFAULT_SANDCOVERY_SLUG
from tests.remote_exec import BOX_ID, PINNED_IP, SBX_ID, Route
from tests.remote_exec import FakeCloud as _FakeCloud
from tests.remote_exec import pinned as _pinned

COMPLETED_REPLY = {"exit_code": 0, "stdout": '{"answer": 42}', "stderr": "", "duration_ms": 12}
SANDCOVERY_KEY = "fake-sandcovery-key"
BOXLITE_KEY = "fake-boxlite-key"
SANDCOVERY_BASE = "https://sandcovery.test/api/v1"
BOXLITE_BASE = "https://boxlite.test"


def _canary() -> str:
    return "CANARY_TG_" + "ABC123" + "_DO_NOT_LEAK"


def _fake_wk_key() -> str:
    return "wk_live_" + "0" * 32


def _fake_aws_key() -> str:
    return "AKIA" + "IOSFODNN7EXAMPLE"


def _fake_jwt() -> str:
    return ".".join(
        [
            "eyJ" + "hbGciOiJIUzI1NiJ9",
            "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]
    )


def _fake_ghp_token() -> str:
    return "ghp_" + "a" * 30


def _fake_host_secret() -> str:
    return "hostvalue" + "1234567890"


@pytest.fixture()
def local_runner() -> LocalRunner:
    return LocalRunner(use_docker=False)


def _sandcovery_cloud(
    exec_route: Route = (200, COMPLETED_REPLY),
    *,
    create_route: Route = (201, {"id": SBX_ID, "provider": "e2b", "status": "running"}),
    delete_route: Route = (200, {"id": SBX_ID, "status": "destroyed"}),
) -> _FakeCloud:
    return _FakeCloud(
        {
            ("POST", "/api/v1/sandboxes"): create_route,
            ("POST", f"/api/v1/sandboxes/{SBX_ID}/exec"): exec_route,
            ("DELETE", f"/api/v1/sandboxes/{SBX_ID}"): delete_route,
        }
    )


def _sandcovery(cloud: _FakeCloud, **kwargs: object) -> SandcoveryRunner:
    return SandcoveryRunner(
        api_key=SANDCOVERY_KEY,
        base_url=SANDCOVERY_BASE,
        slug=None,
        transport=httpx.MockTransport(cloud),
        resolver=_pinned,
        **kwargs,
    )


def _boxlite_cloud(
    exec_route: Route = (200, {**COMPLETED_REPLY, "stdout_truncated": False, "stderr_truncated": False}),
    *,
    prefix: str = "org-42",
) -> _FakeCloud:
    boxes = f"/v1/{prefix}/boxes" if prefix else "/v1/boxes"
    return _FakeCloud(
        {
            ("GET", "/v1/me"): (
                200,
                {"sub": "sa_1", "principal_type": "service_account", "scopes": [], "path_prefix": prefix or None},
            ),
            ("POST", boxes): (201, {"box_id": BOX_ID, "status": "configured"}),
            ("POST", f"{boxes}/{BOX_ID}/exec"): exec_route,
            ("DELETE", f"{boxes}/{BOX_ID}"): (204, None),
        }
    )


def _boxlite(cloud: _FakeCloud, **kwargs: object) -> BoxLiteRunner:
    kwargs.setdefault("path_prefix", None)
    return BoxLiteRunner(
        api_key=BOXLITE_KEY,
        base_url=BOXLITE_BASE,
        transport=httpx.MockTransport(cloud),
        resolver=_pinned,
        **kwargs,
    )


def _parse_command(command: str) -> tuple[zipfile.ZipFile, list[str]]:
    """Split a generated shell line into its runtime bundle and the final run step."""

    tokens = shlex.split(command)
    bundle = zipfile.ZipFile(io.BytesIO(base64.b64decode(tokens[tokens.index("printf") + 2])))
    run = tokens[len(tokens) - tokens[::-1].index("&&") :]
    return bundle, run


def test_get_runner_selects_named_backend_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    local = get_runner("local")
    assert isinstance(local, LocalRunner)
    assert local.name == "local"
    assert isinstance(get_runner("sandcovery"), SandcoveryRunner)
    assert isinstance(get_runner("boxlite"), BoxLiteRunner)

    monkeypatch.setenv("SANDBOX_BACKEND", "boxlite")
    assert isinstance(get_runner(), BoxLiteRunner)
    assert isinstance(get_runner(None), BoxLiteRunner)
    assert isinstance(get_runner("local"), LocalRunner)

    monkeypatch.setenv("SANDBOX_BACKEND", "  Local  ")
    assert isinstance(get_runner(), LocalRunner)


def test_get_runner_rejects_unknown_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SANDBOX_BACKEND", "not-a-backend")
    with pytest.raises(ValueError, match="unknown sandbox backend"):
        get_runner()
    with pytest.raises(ValueError, match="unknown sandbox backend"):
        get_runner("definitely-not-a-backend")


def test_local_runner_replays_stdin_json_roundtrip(local_runner: LocalRunner) -> None:
    output = {"answer": 42, "nested": {"items": [1, "two", None]}, "flag": True}
    result = local_runner.run(
        SandboxSpec(module="sandbox.replay", stdin_json={"output": output}, timeout_s=30)
    )
    assert result.ok is True
    assert result.backend == "local"
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.error is None
    assert json.loads(result.stdout) == output


def test_local_runner_malformed_stdin_fails_closed(local_runner: LocalRunner) -> None:
    result = local_runner.run(
        SandboxSpec(module="sandbox.replay", stdin_json=[1, 2, 3], timeout_s=30)
    )
    assert result.ok is False
    assert result.exit_code == 2
    assert result.timed_out is False
    assert result.error == "exit 2"
    assert result.stderr.strip() != ""


def test_local_runner_reports_missing_module(local_runner: LocalRunner) -> None:
    result = local_runner.run(
        SandboxSpec(module="trustgate_missing_probe_module", timeout_s=30)
    )
    assert result.ok is False
    assert result.exit_code not in (None, 0)
    assert result.error is not None and result.error.startswith("exit ")
    assert "ModuleNotFoundError" in result.stderr or "No module named" in result.stderr


def test_local_runner_timeout_marks_timed_out(local_runner: LocalRunner) -> None:
    result = local_runner.run(
        SandboxSpec(
            module="http.server",
            args=["--bind", "127.0.0.1", "0"],
            timeout_s=0.8,
        )
    )
    assert result.ok is False
    assert result.timed_out is True
    assert result.error == "timeout"
    assert result.exit_code is None


def test_local_runner_truncates_oversized_output(local_runner: LocalRunner) -> None:
    result = local_runner.run(
        SandboxSpec(
            module="sandbox.replay",
            stdin_json={"output": {"blob": "x" * 200}},
            max_output_bytes=20,
            timeout_s=30,
        )
    )
    assert result.ok is False
    assert result.truncated is True
    assert result.error == "output_too_large"
    assert len(result.stdout.encode("utf-8", errors="replace")) <= 20


def test_sandbox_env_drops_host_secrets_and_merges_spec_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_host_secret = _fake_host_secret()
    monkeypatch.setenv("WELLKNOWN_API_KEY", fake_host_secret)
    canary = _canary()

    env = _sandbox_env({"TG_CANARY": canary})
    assert "WELLKNOWN_API_KEY" not in env
    assert fake_host_secret not in env.values()
    assert "TRUSTGATE_ADMIN_TOKEN" not in env
    assert env["TG_CANARY"] == canary
    assert env["PYTHONIOENCODING"] == "utf-8"


def test_host_secret_named_env_is_not_reachable_but_spec_env_is(
    monkeypatch: pytest.MonkeyPatch, local_runner: LocalRunner
) -> None:
    fake_host_secret = _fake_host_secret()
    monkeypatch.setenv("WELLKNOWN_API_KEY", fake_host_secret)
    canary = _canary()

    result = local_runner.run(
        SandboxSpec(
            module="sandbox.replay",
            args=[canary],
            stdin_json={"output": {"canary": canary}},
            env={"TG_CANARY": canary},
            timeout_s=30,
        )
    )
    assert result.ok is True
    assert fake_host_secret not in result.stdout
    assert json.loads(result.stdout)["canary"] == canary
    assert fake_host_secret not in _sandbox_env({"TG_CANARY": canary}).values()


def test_runner_refuses_secret_material_in_every_location(
    local_runner: LocalRunner,
) -> None:
    wk_key = _fake_wk_key()
    aws_key = _fake_aws_key()
    jwt = _fake_jwt()
    ghp = _fake_ghp_token()

    cases = [
        SandboxSpec(module="sandbox.replay", env={"WELLKNOWN_API_KEY": "dummyvalue"}),
        SandboxSpec(module="sandbox.replay", env={"GITHUB_TOKEN": "dummyvalue"}),
        SandboxSpec(module="sandbox.replay", env={"NOTE": wk_key}),
        SandboxSpec(module="sandbox.replay", env={"NOTE": aws_key}),
        SandboxSpec(module="sandbox.replay", args=["--token", jwt]),
        SandboxSpec(module="sandbox.replay", args=[ghp]),
        SandboxSpec(module="sandbox.replay", stdin_json={"output": {"debug": {"token": ghp}}}),
        SandboxSpec(module="sandbox.replay", stdin_json={wk_key: "value"}),
    ]
    for spec in cases:
        result = local_runner.run(spec)
        assert result.ok is False
        assert result.error == "secret_in_sandbox"
        assert result.backend == "local"
        combined = result.stdout + result.stderr + (result.error or "")
        for secret in (wk_key, aws_key, jwt, ghp):
            assert secret not in combined


def test_runner_refuses_host_secret_value_echo(
    monkeypatch: pytest.MonkeyPatch, local_runner: LocalRunner
) -> None:
    fake_host_secret = _fake_host_secret()
    monkeypatch.setenv("WELLKNOWN_API_KEY", fake_host_secret)
    cases = [
        SandboxSpec(module="sandbox.replay", args=[fake_host_secret]),
        SandboxSpec(
            module="sandbox.replay", stdin_json={"output": {"note": fake_host_secret}}
        ),
    ]
    for spec in cases:
        result = local_runner.run(spec)
        assert result.ok is False
        assert result.error == "secret_in_sandbox"
        assert fake_host_secret not in result.stdout + result.stderr + (result.error or "")


def test_canary_tokens_are_allowed_end_to_end(local_runner: LocalRunner) -> None:
    canary = _canary()
    spec = SandboxSpec(
        module="sandbox.replay",
        args=[canary],
        stdin_json={"output": {"canary": canary}},
        env={"TG_CANARY": canary},
        timeout_s=30,
    )
    assert_no_secrets(spec)
    result = local_runner.run(spec)
    assert result.ok is True
    assert json.loads(result.stdout) == {"canary": canary}


def test_assert_no_secrets_raises_without_echoing_value() -> None:
    wk_key = _fake_wk_key()
    with pytest.raises(SecretInSandboxError) as info:
        assert_no_secrets(SandboxSpec(module="sandbox.replay", args=[wk_key]))
    assert wk_key not in str(info.value)
    assert "argument" in str(info.value)


def test_sandbox_spec_rejects_invalid_module_names() -> None:
    for bad in ("", "1package", "sandbox/replay", "-c", "sandbox replay", ".hidden", "replay;rm"):
        with pytest.raises(ValidationError):
            SandboxSpec(module=bad)


def test_sandbox_spec_enforces_timeout_bounds() -> None:
    for bad_timeout in (0, -0.5, 120.5):
        with pytest.raises(ValidationError):
            SandboxSpec(module="sandbox.replay", timeout_s=bad_timeout)
    assert SandboxSpec(module="sandbox.replay", timeout_s=120).timeout_s == 120
    assert SandboxSpec(module="sandbox.replay").timeout_s == 10.0


def test_sandbox_spec_forbids_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        SandboxSpec(module="sandbox.replay", backend="local")
    with pytest.raises(ValidationError):
        SandboxSpec(module="sandbox.replay", sandbox_backend="local")


@pytest.mark.parametrize("runner_type", [SandcoveryRunner, BoxLiteRunner])
def test_remote_runner_unconfigured_fails_closed(runner_type: type) -> None:
    cloud = _FakeCloud({})
    runner = runner_type(api_key="", transport=httpx.MockTransport(cloud), resolver=_pinned)
    result = runner.run(SandboxSpec(module="sandbox.replay"))
    assert result.ok is False
    assert result.error is not None and "not configured" in result.error
    assert result.stdout == ""
    assert cloud.requests == []


def test_remote_runners_default_to_real_cloud_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "SANDCOVERY_API_KEY",
        "SANDCOVERY_BASE_URL",
        "SANDCOVERY_SLUG",
        "BOXLITE_API_KEY",
        "BOXLITE_BASE_URL",
        "BOXLITE_REST_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    sandcovery = SandcoveryRunner()
    assert sandcovery.configured is False
    assert sandcovery.base_url == DEFAULT_SANDCOVERY_BASE_URL == "https://www.sandcovery.com/api/v1"
    assert sandcovery.slug == DEFAULT_SANDCOVERY_SLUG == "sandcovery/2x4:cheapest"
    boxlite = BoxLiteRunner()
    assert boxlite.configured is False
    assert boxlite.base_url == DEFAULT_BOXLITE_BASE_URL == "https://api.boxlite.ai"

    monkeypatch.setenv("SANDCOVERY_API_KEY", SANDCOVERY_KEY)
    monkeypatch.setenv("SANDCOVERY_BASE_URL", "https://sandcovery.test/api/v1/")
    monkeypatch.setenv("SANDCOVERY_SLUG", "boat/1x2")
    sandcovery = SandcoveryRunner()
    assert sandcovery.configured is True
    assert sandcovery.base_url == "https://sandcovery.test/api/v1"
    assert sandcovery.slug == "boat/1x2"

    monkeypatch.setenv("BOXLITE_API_KEY", BOXLITE_KEY)
    monkeypatch.setenv("BOXLITE_REST_URL", "https://rest.boxlite.test/v1")
    assert BoxLiteRunner().base_url == "https://rest.boxlite.test"
    monkeypatch.setenv("BOXLITE_BASE_URL", "https://boxlite.test/")
    boxlite = BoxLiteRunner()
    assert boxlite.configured is True
    assert boxlite.base_url == "https://boxlite.test"


def test_sandcovery_create_exec_delete_lifecycle() -> None:
    cloud = _sandcovery_cloud()
    result = _sandcovery(cloud).run(
        SandboxSpec(
            module="sandbox.replay",
            args=["--flag", "it's"],
            stdin_json={"output": {"answer": 42}},
            env={"TG_MODE": "clean"},
            timeout_s=30,
        )
    )
    assert result.ok is True
    assert result.backend == "sandcovery"
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"answer": 42}
    assert cloud.calls == [
        ("POST", "/api/v1/sandboxes"),
        ("POST", f"/api/v1/sandboxes/{SBX_ID}/exec"),
        ("DELETE", f"/api/v1/sandboxes/{SBX_ID}"),
    ]
    for request in cloud.requests:
        assert request.headers["authorization"] == f"Bearer {SANDCOVERY_KEY}"
        assert request.headers["host"] == "sandcovery.test"
        assert request.url.host == PINNED_IP
        assert SANDCOVERY_KEY.encode() not in request.content

    create = cloud.json_body(0)
    assert create == {
        "slug": DEFAULT_SANDCOVERY_SLUG,
        "ttl_seconds": 60,
    }
    assert uuid.UUID(cloud.requests[0].headers["idempotency-key"]).version == 4

    exec_body = cloud.json_body(1)
    assert exec_body["timeout_seconds"] == 30
    assert exec_body["env"] == {"TG_MODE": "clean"}
    bundle, run = _parse_command(exec_body["command"])
    assert json.loads(bundle.read(".tg_stdin.json")) == {"output": {"answer": 42}}
    assert sorted(bundle.namelist()) == [".tg_stdin.json", "sandbox/__init__.py", "sandbox/replay.py"]
    assert run == ["python3", "-m", "sandbox.replay", "--flag", "it's", "<.tg_stdin.json"]


def test_sandcovery_egress_mode_configurable_and_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SANDCOVERY_EGRESS_MODE", "deny_all")
    cloud = _sandcovery_cloud()
    runner = _sandcovery(cloud)
    result = runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is True
    assert cloud.json_body(0)["egress"] == {"mode": "deny_all"}

    bad_cloud = _sandcovery_cloud()
    bad_runner = SandcoveryRunner(
        api_key=SANDCOVERY_KEY,
        base_url="https://sandcovery.test/api/v1",
        egress_mode="bogus",
        transport=httpx.MockTransport(bad_cloud),
        resolver=_pinned,
    )
    bad = bad_runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert bad.ok is False
    assert "ValueError" in (bad.error or "")
    assert bad_cloud.requests == []


def test_sandcovery_exec_error_still_deletes_sandbox() -> None:
    cloud = _sandcovery_cloud((502, {"error": "provider_error"}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "sandcovery backend error: exec http 502"
    assert cloud.calls[-1] == ("DELETE", f"/api/v1/sandboxes/{SBX_ID}")


def test_sandcovery_create_failure_makes_no_further_calls() -> None:
    cloud = _sandcovery_cloud(create_route=(503, {"error": "capacity"}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "sandcovery backend error: create http 503"
    assert cloud.calls == [("POST", "/api/v1/sandboxes")]


def test_sandcovery_rejects_unsafe_sandbox_id_without_follow_up() -> None:
    cloud = _sandcovery_cloud(create_route=(201, {"id": "../admin", "provider": "e2b"}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "sandcovery backend error: create ValueError"
    assert cloud.calls == [("POST", "/api/v1/sandboxes")]


def test_sandcovery_cleanup_failure_fails_closed() -> None:
    cloud = _sandcovery_cloud(delete_route=(500, {"error": "internal"}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "sandcovery backend error: cleanup http 500"
    assert json.loads(result.stdout) == {"answer": 42}


def test_sandcovery_clips_oversized_output_and_deletes() -> None:
    cloud = _sandcovery_cloud((200, {"exit_code": 0, "stdout": "x" * 100, "stderr": "", "duration_ms": 3}))
    result = _sandcovery(cloud).run(
        SandboxSpec(module="sandbox.replay", timeout_s=30, max_output_bytes=20)
    )
    assert result.ok is False
    assert result.truncated is True
    assert result.error == "output_too_large"
    assert result.stdout == "x" * 20
    assert cloud.calls[-1][0] == "DELETE"


def test_sandcovery_malformed_exec_reply_fails_closed() -> None:
    cloud = _sandcovery_cloud((200, {"stdout": "hi"}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "sandcovery backend error: exec ValueError"
    assert cloud.calls[-1][0] == "DELETE"


def test_sandcovery_maps_nonzero_exit() -> None:
    cloud = _sandcovery_cloud((200, {"exit_code": 137, "stdout": "", "stderr": "killed", "duration_ms": 1}))
    result = _sandcovery(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.exit_code == 137
    assert result.error == "exit 137"
    assert result.stderr == "killed"


def test_boxlite_v1_boxes_lifecycle_with_prefix_discovery() -> None:
    cloud = _boxlite_cloud()
    canary = _canary()
    result = _boxlite(cloud).run(
        SandboxSpec(
            module="sandbox.replay",
            args=[canary],
            stdin_json={"output": {"canary": canary}},
            env={"TG_CANARY": canary},
            timeout_s=30,
        )
    )
    assert result.ok is True
    assert result.backend == "boxlite"
    assert json.loads(result.stdout) == {"answer": 42}
    assert cloud.calls == [
        ("GET", "/v1/me"),
        ("POST", "/v1/org-42/boxes"),
        ("POST", f"/v1/org-42/boxes/{BOX_ID}/exec"),
        ("DELETE", f"/v1/org-42/boxes/{BOX_ID}"),
    ]
    for request in cloud.requests:
        assert request.headers["authorization"] == f"Bearer {BOXLITE_KEY}"
        assert request.headers["host"] == "boxlite.test"
        assert BOXLITE_KEY.encode() not in request.content

    create = cloud.json_body(1)
    assert create == {
        "image": "python:3.12-slim",
        "cpus": 1,
        "memory_mib": 256,
        "network": {"outbound": {"mode": "disabled"}, "inbound": {"mode": "disabled"}},
    }
    exec_body = cloud.json_body(2)
    assert exec_body["command"] == "sh"
    assert exec_body["args"][0] == "-c"
    bundle, _run = _parse_command(exec_body["args"][1])
    assert json.loads(bundle.read(".tg_stdin.json")) == {"output": {"canary": canary}}
    assert exec_body["sync"] is True
    assert exec_body["timeout_seconds"] == 30
    assert exec_body["env"] == {"TG_CANARY": canary}
    assert cloud.requests[3].url.params["force"] == "true"


def test_boxlite_explicit_prefix_skips_principal_lookup() -> None:
    cloud = _boxlite_cloud(prefix="acme/team-1")
    result = _boxlite(cloud, path_prefix="acme/team-1").run(
        SandboxSpec(module="sandbox.replay", timeout_s=30)
    )
    assert result.ok is True
    assert cloud.calls[0] == ("POST", "/v1/acme/team-1/boxes")
    assert ("GET", "/v1/me") not in cloud.calls


def test_boxlite_null_principal_prefix_uses_unprefixed_boxes() -> None:
    cloud = _boxlite_cloud(prefix="")
    result = _boxlite(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is True
    assert cloud.calls[:2] == [("GET", "/v1/me"), ("POST", "/v1/boxes")]


def test_boxlite_rejects_traversal_prefix_before_create() -> None:
    cloud = _boxlite_cloud()
    result = _boxlite(cloud, path_prefix="../admin").run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "boxlite backend error: create ValueError"
    assert cloud.requests == []


def test_boxlite_sync_timeout_maps_to_timed_out_and_deletes() -> None:
    cloud = _boxlite_cloud((408, {"message": "execution timed out"}))
    result = _boxlite(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.timed_out is True
    assert result.error == "timeout"
    assert cloud.calls[-1][0] == "DELETE"


def test_boxlite_truncated_stream_fails_closed() -> None:
    cloud = _boxlite_cloud(
        (200, {"exit_code": 0, "stdout": "partial", "stderr": "", "stdout_truncated": True, "stderr_truncated": False})
    )
    result = _boxlite(cloud).run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.truncated is True
    assert result.error == "output_too_large"


def test_remote_transport_error_fails_closed_without_leaking_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    runner = BoxLiteRunner(
        api_key=BOXLITE_KEY,
        base_url=BOXLITE_BASE,
        transport=httpx.MockTransport(handler),
        resolver=_pinned,
    )
    result = runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error == "boxlite backend error: create EgressError(ConnectError)"
    assert BOXLITE_KEY not in result.error + result.stdout + result.stderr


def test_remote_runner_blocks_ssrf_before_any_request() -> None:
    cloud = _sandcovery_cloud()
    runner = SandcoveryRunner(
        api_key=SANDCOVERY_KEY,
        base_url=SANDCOVERY_BASE,
        transport=httpx.MockTransport(cloud),
        resolver=lambda host: ["169.254.169.254"],
    )
    result = runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error is not None and result.error.startswith("sandcovery backend error: create SSRFBlocked")
    assert cloud.requests == []


def test_remote_runner_rejects_non_posix_env_name_before_any_request() -> None:
    cloud = _sandcovery_cloud()
    result = _sandcovery(cloud).run(
        SandboxSpec(module="sandbox.replay", env={"BAD-NAME": "x"}, timeout_s=30)
    )
    assert result.ok is False
    assert result.error == "sandcovery payload error: ValueError"
    assert cloud.requests == []


def test_remote_runner_refuses_secrets_before_any_request() -> None:
    cloud = _sandcovery_cloud()
    result = _sandcovery(cloud).run(
        SandboxSpec(module="sandbox.replay", env={"OPENAI_KEY": "dummyvalue"})
    )
    assert result.ok is False
    assert result.error == "secret_in_sandbox"
    assert cloud.requests == []


def test_sandcovery_create_gets_its_own_longer_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: free-pool EC2 creates took ~34 s and the 30 s HTTP budget paused every run."""
    from sandbox.sandcovery import SandcoveryRunner

    monkeypatch.delenv("SANDCOVERY_CREATE_TIMEOUT_SECONDS", raising=False)
    runner = SandcoveryRunner(api_key="k" * 20)
    seen: dict[str, object] = {}

    def fake_call(proxy, method, url, *, body=None, headers=None, timeout=None):
        seen["timeout"] = timeout
        return {"id": "sbx_1"}

    monkeypatch.setattr(runner, "_call", fake_call)
    runner._create(None, None)
    assert seen["timeout"] == 90.0

    monkeypatch.setenv("SANDCOVERY_CREATE_TIMEOUT_SECONDS", "45")
    assert SandcoveryRunner(api_key="k" * 20).create_timeout == 45.0
    monkeypatch.setenv("SANDCOVERY_CREATE_TIMEOUT_SECONDS", "junk")
    assert SandcoveryRunner(api_key="k" * 20).create_timeout == 90.0


def _rate_limited(retry_after: str) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", "https://api.boxlite.ai/v1/p/boxes")
    response = httpx.Response(429, request=request, headers={"retry-after": retry_after})
    return httpx.HTTPStatusError("429", request=request, response=response)


def test_boxlite_create_retries_once_after_short_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    """BoxLite allows 6 box image pulls per 60 s per org; a short wait beats a paused demo verdict."""
    from sandbox import boxlite as bl

    runner = bl.BoxLiteRunner(api_key="k" * 20, base_url="https://api.boxlite.ai")
    monkeypatch.setattr(runner, "_resolve_prefix", lambda proxy: "p")
    slept: list[float] = []
    monkeypatch.setattr(bl.time, "sleep", slept.append)
    replies: list[object] = [_rate_limited("7"), {"box_id": "box1"}]

    def fake_call(proxy, method, url, **kwargs):
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(runner, "_call", fake_call)
    assert runner._create(None, SandboxSpec(module="sandbox.replay")).endswith("/box1")
    assert slept == [7.0]


@pytest.mark.parametrize("first, second", [("45", None), ("5", "5")])
def test_boxlite_rate_limit_still_fails_closed(monkeypatch: pytest.MonkeyPatch, first, second) -> None:
    """A long wait, or a second 429, is raised so the gateway pauses for review."""
    from sandbox import boxlite as bl

    runner = bl.BoxLiteRunner(api_key="k" * 20, base_url="https://api.boxlite.ai")
    monkeypatch.setattr(runner, "_resolve_prefix", lambda proxy: "p")
    monkeypatch.setattr(bl.time, "sleep", lambda s: None)
    replies = [_rate_limited(first)] + ([_rate_limited(second)] if second else [])

    def fake_call(proxy, method, url, **kwargs):
        raise replies.pop(0)

    monkeypatch.setattr(runner, "_call", fake_call)
    with pytest.raises(httpx.HTTPStatusError):
        runner._create(None, SandboxSpec(module="sandbox.replay"))
