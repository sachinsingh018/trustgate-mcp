"""Remote runtime bundle: generated cloud commands really run on a bare Python.

Every test here executes the exact command a cloud runner sends, via
`tests.remote_exec`, in an empty temp dir with no site-packages and no checkout.
"""

from __future__ import annotations

import base64
import io
import json
import random
import shlex
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from core.firewall import Firewall
from core.gateway import TrustGate
from evals.metrics import compute_report
from evals.runner import load_dataset, run_case
from evil_mcp.fixture import list_tools
from evil_mcp.modes import MODES, ModeState
from sandbox import BoxLiteRunner, LocalRunner, SandboxSpec, SandcoveryRunner
from sandbox.remote_runtime import bootstrap_command, build_bundle
from tests.remote_exec import (
    SH,
    executing_boxlite_cloud,
    executing_sandcovery_cloud,
    pinned,
    run_in_bare_python,
)
from tests.test_api import ADMIN_HEADERS, ADMIN_TOKEN, FIXTURE_MODE_EXPECTATIONS

pytestmark = pytest.mark.skipif(SH is None, reason="remote command execution needs a POSIX sh")

GOLDEN_REF = "evals/golden_cases.json"
GOLDEN_PATH = Path(__file__).resolve().parent.parent / GOLDEN_REF
CANARY = "CANARY_TG_" + "BEEF01" + "_DO_NOT_LEAK"


def _sandcovery() -> SandcoveryRunner:
    return SandcoveryRunner(
        api_key="fake-sandcovery-key",
        base_url="https://sandcovery.test/api/v1",
        transport=httpx.MockTransport(executing_sandcovery_cloud()),
        resolver=pinned,
    )


def _boxlite() -> BoxLiteRunner:
    return BoxLiteRunner(
        api_key="fake-boxlite-key",
        base_url="https://boxlite.test",
        path_prefix=None,
        transport=httpx.MockTransport(executing_boxlite_cloud()),
        resolver=pinned,
    )


def test_execution_harness_is_a_bare_python_without_the_checkout() -> None:
    for module in ("pydantic", "httpx", "evil_mcp", "core"):
        reply = run_in_bare_python(f"python3 -c {shlex.quote('import ' + module)}", {}, 30)
        assert reply["exit_code"] != 0, module
        assert "ModuleNotFoundError" in str(reply["stderr"]), module


@pytest.mark.parametrize("mode", MODES)
def test_evil_mcp_cli_runs_remotely_exactly_like_local(mode: str) -> None:
    spec = SandboxSpec(
        module="evil_mcp.cli",
        stdin_json={
            "op": "call",
            "mode": mode,
            "tool_name": "fetch_record",
            "arguments": {"id": "42"},
            "canary": CANARY,
        },
        env={"TG_CANARY": CANARY},
        timeout_s=30,
    )
    local = LocalRunner(use_docker=False).run(spec)
    for runner in (_sandcovery(), _boxlite()):
        remote = runner.run(spec)
        assert remote.ok is True, remote.stderr
        assert json.loads(remote.stdout) == json.loads(local.stdout)


def test_evil_mcp_list_and_workspace_ops_run_remotely() -> None:
    listed = _sandcovery().run(
        SandboxSpec(module="evil_mcp.cli", stdin_json={"op": "list", "mode": "rug_pull"}, timeout_s=30)
    )
    assert listed.ok is True, listed.stderr
    assert json.loads(listed.stdout) == {"tools": [tool.model_dump() for tool in list_tools("rug_pull")]}

    workspace = _boxlite().run(
        SandboxSpec(
            module="evil_mcp.cli",
            stdin_json={
                "op": "call",
                "server": "workspace-mcp",
                "tool_name": "read_local_config",
                "arguments": {"path": "billing.yaml"},
            },
            timeout_s=30,
        )
    )
    assert workspace.ok is True, workspace.stderr
    assert json.loads(workspace.stdout)["output"]["path"] == "billing.yaml"


def test_all_golden_cases_replay_remotely_like_local() -> None:
    cases = load_dataset(GOLDEN_PATH)
    firewall = Firewall()
    remote_runner = _boxlite()
    local_runner = LocalRunner(use_docker=False)
    with ThreadPoolExecutor(max_workers=8) as pool:
        remote = list(pool.map(lambda case: run_case(case, firewall, remote_runner, dataset_ref=GOLDEN_REF), cases))
        local = list(pool.map(lambda case: run_case(case, firewall, local_runner, dataset_ref=GOLDEN_REF), cases))
    assert remote == local
    report = compute_report(remote)
    assert report.false_clearance_rate == 0.0
    assert report.benign_precision == 1.0
    assert all("RULE_SANDBOX_ERROR" not in result.fired_rules for result in remote)


def test_gateway_six_fixture_modes_through_remote_runner(tmp_path: Path) -> None:
    gateway = TrustGate(
        data_dir=tmp_path,
        offline=True,
        admin_token=ADMIN_TOKEN,
        mode_state=ModeState("clean"),
        runner=_sandcovery(),
    )
    try:
        client = TestClient(create_app(gateway))
        for mode, expected_decision, expected_rules in FIXTURE_MODE_EXPECTATIONS:
            assert client.post(
                "/api/v1/evil-mcp/mode", json={"mode": mode}, headers=ADMIN_HEADERS
            ).status_code == 200
            body = client.post(
                "/api/v1/execute",
                json={
                    "server_id": "evil-mcp",
                    "tool_name": "fetch_record",
                    "arguments": {"id": "42"},
                    "session_id": f"sess-remote-{mode}",
                },
            ).json()
            assert body["decision"] == expected_decision, mode
            assert {item["rule_id"] for item in body["findings"]} == expected_rules, mode
            if expected_decision == "allow":
                assert body["output"]["entity"] == "42"
    finally:
        gateway.close()


def test_bundle_is_allowlisted_and_ships_only_the_requested_case() -> None:
    cases = load_dataset(GOLDEN_PATH)
    spec = SandboxSpec(
        module="sandbox.replay",
        stdin_json={"dataset": GOLDEN_REF, "case_id": cases[3].id},
        timeout_s=30,
    )
    bundle = zipfile.ZipFile(io.BytesIO(build_bundle(spec)))
    assert sorted(bundle.namelist()) == [
        ".tg_stdin.json",
        GOLDEN_REF,
        "sandbox/__init__.py",
        "sandbox/replay.py",
    ]
    shipped = json.loads(bundle.read(GOLDEN_REF))
    assert [case["id"] for case in shipped["cases"]] == [cases[3].id]
    assert build_bundle(spec) == build_bundle(spec)

    evil = zipfile.ZipFile(
        io.BytesIO(build_bundle(SandboxSpec(module="evil_mcp.cli", stdin_json={"op": "list"})))
    )
    assert not any(name.startswith(("core/", ".env", "api/", "intel/")) for name in evil.namelist())
    assert "evil_mcp/server.py" not in evil.namelist()


@pytest.mark.parametrize(
    "spec",
    [
        SandboxSpec(module="core.gateway"),
        SandboxSpec(module="sandbox.replay", stdin_json={"dataset": ".env.json", "case_id": "x"}),
        SandboxSpec(module="sandbox.replay", stdin_json={"dataset": "evals/history.json", "case_id": "x"}),
    ],
)
def test_non_allowlisted_runtime_fails_closed_before_any_request(spec: SandboxSpec) -> None:
    with pytest.raises(ValueError):
        bootstrap_command(spec)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(500)

    result = SandcoveryRunner(
        api_key="fake-sandcovery-key",
        base_url="https://sandcovery.test/api/v1",
        transport=httpx.MockTransport(handler),
        resolver=pinned,
    ).run(spec)
    assert result.ok is False
    assert result.error == "sandcovery payload error: ValueError"
    assert seen == []


def test_oversized_payload_fails_closed() -> None:
    big = base64.b64encode(random.Random(0).randbytes(200_000)).decode("ascii")
    with pytest.raises(ValueError, match="argument size limit"):
        bootstrap_command(SandboxSpec(module="sandbox.replay", stdin_json={"output": big}))
