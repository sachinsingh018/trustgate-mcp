"""Sandbox contract tests: selection, secret screening, execution, and remote adapters."""

from __future__ import annotations

import json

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
from sandbox.local import _sandbox_env

COMPLETED_REPLY = {"exit_code": 0, "stdout": '{"answer": 42}', "stderr": ""}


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


def _capture_transport(
    reply: dict[str, object] | None = None,
) -> tuple[httpx.MockTransport, list[httpx.Request]]:
    captured: list[httpx.Request] = []
    body = COMPLETED_REPLY if reply is None else reply

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json=body)

    return httpx.MockTransport(handler), captured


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
    runner = runner_type(api_key="", base_url="")
    result = runner.run(SandboxSpec(module="sandbox.replay"))
    assert result.ok is False
    assert result.error is not None and "not configured" in result.error
    assert result.stdout == ""


def test_remote_runner_reads_credentials_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SANDCOVERY_API_KEY", raising=False)
    monkeypatch.delenv("SANDCOVERY_BASE_URL", raising=False)
    assert SandcoveryRunner().configured is False

    monkeypatch.setenv("SANDCOVERY_API_KEY", "fake-sandcovery-key")
    monkeypatch.setenv("SANDCOVERY_BASE_URL", "https://sandcovery.invalid/")
    runner = SandcoveryRunner()
    assert runner.configured is True
    assert runner.endpoint == "https://sandcovery.invalid/run"


def test_sandcovery_maps_response_and_requests_deny_all_egress() -> None:
    transport, captured = _capture_transport()
    api_key = "fake-sandcovery-key"
    runner = SandcoveryRunner(
        api_key=api_key,
        base_url="https://sandcovery.invalid",
        transport=transport,
    )
    result = runner.run(
        SandboxSpec(module="sandbox.replay", stdin_json={"output": {"answer": 42}}, timeout_s=30)
    )
    assert result.ok is True
    assert result.backend == "sandcovery"
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"answer": 42}
    assert len(captured) == 1

    request = captured[0]
    assert str(request.url) == "https://sandcovery.invalid/run"
    assert request.headers["authorization"] == f"Bearer {api_key}"
    raw_body = request.content.decode("utf-8")
    assert api_key not in raw_body
    payload = json.loads(raw_body)
    assert payload["egress"] == "deny_all"
    assert payload["module"] == "sandbox.replay"
    assert payload["stdin_json"] == {"output": {"answer": 42}}
    assert payload["env"] == {}


def test_boxlite_declares_deny_all_network_and_host_proxy_injection() -> None:
    transport, captured = _capture_transport()
    api_key = "fake-boxlite-key"
    canary = _canary()
    runner = BoxLiteRunner(
        api_key=api_key,
        base_url="https://boxlite.invalid",
        transport=transport,
    )
    result = runner.run(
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
    assert len(captured) == 1

    request = captured[0]
    assert request.headers["authorization"] == f"Bearer {api_key}"
    raw_body = request.content.decode("utf-8")
    assert api_key not in raw_body
    payload = json.loads(raw_body)
    assert payload["vm"]["network"]["mode"] == "deny_all"
    assert payload["secret_injection"] == {
        "mode": "host_proxy",
        "stage": "egress_proxy",
        "headers": {},
        "env": {},
    }
    assert payload["exec"]["env"] == {"TG_CANARY": canary}
    assert payload["exec"]["stdin_json"] == {"output": {"canary": canary}}


def test_remote_transport_error_fails_closed_without_leaking_key() -> None:
    api_key = "fake-boxlite-key"

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    runner = BoxLiteRunner(
        api_key=api_key,
        base_url="https://boxlite.invalid",
        transport=httpx.MockTransport(handler),
    )
    result = runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error is not None
    assert "backend error" in result.error
    assert "ConnectError" in result.error
    assert api_key not in result.error
    assert api_key not in result.stdout
    assert api_key not in result.stderr


def test_remote_malformed_reply_fails_closed() -> None:
    transport, _captured = _capture_transport({"stdout": "hi"})
    runner = SandcoveryRunner(
        api_key="fake-sandcovery-key",
        base_url="https://sandcovery.invalid",
        transport=transport,
    )
    result = runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert result.ok is False
    assert result.error is not None and "backend error" in result.error
    assert "ValueError" in result.error


def test_remote_maps_nonzero_exit_and_timeout() -> None:
    exit_transport, _ = _capture_transport(
        {"exit_code": 3, "stdout": "", "stderr": "boom"}
    )
    exit_runner = SandcoveryRunner(
        api_key="fake-sandcovery-key",
        base_url="https://sandcovery.invalid",
        transport=exit_transport,
    )
    exit_result = exit_runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert exit_result.ok is False
    assert exit_result.exit_code == 3
    assert exit_result.error == "exit 3"
    assert exit_result.stderr == "boom"

    timeout_transport, _ = _capture_transport(
        {"exit_code": 124, "stdout": "", "stderr": "", "timed_out": True}
    )
    timeout_runner = BoxLiteRunner(
        api_key="fake-boxlite-key",
        base_url="https://boxlite.invalid",
        transport=timeout_transport,
    )
    timeout_result = timeout_runner.run(SandboxSpec(module="sandbox.replay", timeout_s=30))
    assert timeout_result.ok is False
    assert timeout_result.timed_out is True
    assert timeout_result.error == "timeout"


def test_remote_runner_refuses_secrets_before_any_request() -> None:
    called: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request)
        return httpx.Response(200, json=COMPLETED_REPLY)

    runner = SandcoveryRunner(
        api_key="fake-sandcovery-key",
        base_url="https://sandcovery.invalid",
        transport=httpx.MockTransport(handler),
    )
    result = runner.run(
        SandboxSpec(module="sandbox.replay", env={"OPENAI_KEY": "dummyvalue"})
    )
    assert result.ok is False
    assert result.error == "secret_in_sandbox"
    assert called == []
