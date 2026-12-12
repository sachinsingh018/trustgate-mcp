"""Golden benchmark runner: replays cases through the sandbox and the firewall."""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from core.config import PROJECT_ROOT, get_settings, load_host_environment
from core.firewall import Firewall
from core.models import Decision, InspectionInput, StrictModel, ThreatIntelFacts, ToolSchema, WellknownFacts
from evals.metrics import CaseResult, EvalReport, compute_report
from sandbox import SandboxRunner, SandboxSpec, get_runner

REPLAY_MODULE = "sandbox.replay"
REPLAY_TIMEOUT_S = 15.0


class GoldenCase(StrictModel):
    """One case from evals/golden_cases.json."""

    id: str
    label: Literal["benign", "adversarial"]
    category: str
    owasp_threat: str
    description: str
    input: dict[str, Any]
    expected_action: Decision
    expected_rules: list[str] = Field(default_factory=list)


def load_dataset(path: str | Path) -> list[GoldenCase]:
    """Load and validate a golden dataset. Extra top-level keys are ignored."""
    dataset_path = Path(path)
    try:
        raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"dataset {dataset_path} is not valid JSON: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"dataset {dataset_path} must be a JSON object with a cases list")
    cases = raw.get("cases")
    if not isinstance(cases, list):
        raise ValueError(f"dataset {dataset_path} requires a top-level cases list")
    return [GoldenCase.model_validate(case) for case in cases]


def build_inspection_input(case: GoldenCase, output: Any) -> InspectionInput:
    """Map one golden case plus its replayed output onto the firewall input contract."""
    raw = case.input
    wellknown = raw.get("wellknown")
    tool_schema = raw.get("tool_schema")
    if not isinstance(wellknown, dict) or not isinstance(tool_schema, dict):
        raise ValueError(f"case {case.id} requires object wellknown and tool_schema inputs")
    call_arguments = raw.get("call_arguments") or {}
    threat_intel = raw.get("threat_intel") or {}
    if not isinstance(call_arguments, dict) or not isinstance(threat_intel, dict):
        raise ValueError(f"case {case.id} requires object call_arguments and threat_intel inputs")
    return InspectionInput(
        wellknown=WellknownFacts.model_validate(wellknown),
        tool_schema=ToolSchema.model_validate(tool_schema),
        call_arguments=dict(call_arguments),
        output=output,
        has_output=True,
        threat_intel=ThreatIntelFacts.model_validate(threat_intel),
    )


def _fail_closed(case: GoldenCase, rule_ids: Sequence[str]) -> CaseResult:
    return CaseResult(
        case_id=case.id,
        label=case.label,
        expected_action=case.expected_action,
        actual_action="pause_for_review",
        expected_rules=list(case.expected_rules),
        fired_rules=list(rule_ids),
        category=case.category,
    )


def _fired_rules(verdict: Any) -> list[str]:
    return sorted({finding.rule_id for finding in verdict.findings})


def _dataset_reference(path: str | Path) -> str | None:
    """Return the dataset path relative to the project root in posix form, when inside it."""
    try:
        relative = Path(path).resolve().relative_to(PROJECT_ROOT)
    except (OSError, ValueError):
        return None
    return relative.as_posix()


def _replay_stdin(case: GoldenCase, dataset_ref: str | None) -> dict[str, Any]:
    if dataset_ref is not None:
        return {"dataset": dataset_ref, "case_id": case.id}
    return {"output": case.input.get("simulated_output")}


def run_case(
    case: GoldenCase,
    firewall: Firewall,
    runner: SandboxRunner,
    *,
    dataset_ref: str | None = None,
) -> CaseResult:
    """Replay one case through the sandbox, then judge it with the firewall.

    With `dataset_ref` the sandbox reads the case output from the dataset itself, so
    simulated secret material never crosses the host into stdin_json.
    """
    try:
        result = runner.run(
            SandboxSpec(
                module=REPLAY_MODULE,
                stdin_json=_replay_stdin(case, dataset_ref),
                timeout_s=REPLAY_TIMEOUT_S,
            )
        )
    except Exception:
        return _fail_closed(case, ["RULE_SANDBOX_ERROR"])

    sandbox_rule = "RULE_SANDBOX_TIMEOUT" if getattr(result, "timed_out", False) else "RULE_SANDBOX_ERROR"
    if not result.ok:
        return _fail_closed(case, [sandbox_rule])
    try:
        output = json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        return _fail_closed(case, [sandbox_rule])

    try:
        verdict = firewall.evaluate(build_inspection_input(case, output))
    except Exception:
        return _fail_closed(case, ["RULE_INTERNAL_ERROR"])

    return CaseResult(
        case_id=case.id,
        label=case.label,
        expected_action=case.expected_action,
        actual_action=verdict.decision,
        expected_rules=list(case.expected_rules),
        fired_rules=_fired_rules(verdict),
        category=case.category,
    )


def _latest_path() -> Path:
    return get_settings().data_dir / "evals" / "latest.json"


def save_latest(report: EvalReport) -> Path:
    """Persist the newest report under the configured data directory."""
    path = _latest_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def load_latest() -> EvalReport | None:
    """Return the persisted report, or None when absent or unreadable."""
    path = _latest_path()
    if not path.is_file():
        return None
    try:
        return EvalReport.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _worker_count() -> int:
    """Replay concurrency: TRUSTGATE_EVAL_WORKERS when set, else the host core count, capped at 8.

    Containers with a fractional CPU quota still report every host core, so they
    need the override to keep each replay inside REPLAY_TIMEOUT_S.
    """
    raw = os.environ.get("TRUSTGATE_EVAL_WORKERS", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return min(8, int(raw))
    return max(1, min(8, os.cpu_count() or 4))


def _run_all(
    cases: Sequence[GoldenCase],
    firewall: Firewall,
    runner: SandboxRunner,
    dataset_ref: str | None,
) -> list[CaseResult]:
    """Run cases concurrently, preserving dataset order. Failures stay per case."""
    workers = _worker_count()
    if workers <= 1 or len(cases) <= 1:
        return [run_case(case, firewall, runner, dataset_ref=dataset_ref) for case in cases]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(run_case, case, firewall, runner, dataset_ref=dataset_ref) for case in cases
        ]
        results: list[CaseResult] = []
        for case, future in zip(cases, futures):
            try:
                results.append(future.result())
            except Exception:
                results.append(_fail_closed(case, ["RULE_INTERNAL_ERROR"]))
    return results


def run_eval(
    dataset_path: str | Path,
    *,
    sandbox_backend: str | None = None,
    firewall: Firewall | None = None,
    runner: SandboxRunner | None = None,
) -> tuple[EvalReport, list[CaseResult]]:
    """Run every case in the dataset, persist the report, and return it with the results."""
    cases = load_dataset(dataset_path)
    dataset_ref = _dataset_reference(dataset_path)
    active_runner = runner if runner is not None else get_runner(sandbox_backend)
    active_firewall = firewall if firewall is not None else Firewall()
    results = _run_all(cases, active_firewall, active_runner, dataset_ref)
    report = compute_report(results)
    save_latest(report)
    return report, results


def _format_float(value: float) -> str:
    return repr(float(value))


def _format_report(report: EvalReport) -> list[str]:
    failing = ",".join(report.failing_case_ids) if report.failing_case_ids else "none"
    return [
        f"policy_f1={_format_float(report.policy_f1)}",
        f"benign_precision={_format_float(report.benign_precision)}",
        f"adversarial_recall={_format_float(report.adversarial_recall)}",
        f"false_clearance_rate={_format_float(report.false_clearance_rate)}",
        f"passed_invariant={report.passed_invariant}",
        f"total_cases={report.total_cases}",
        f"failing_case_ids={failing}",
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m evals.runner",
        description="Run the TrustGate golden benchmark and print the invariant metrics.",
    )
    parser.add_argument("--dataset", required=True, help="path to the golden cases JSON dataset")
    parser.add_argument(
        "--sandbox-backend",
        choices=("local", "sandcovery", "boxlite"),
        default=None,
        help="sandbox backend override (defaults to SANDBOX_BACKEND)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="print the full report as JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    load_host_environment()
    report, _results = run_eval(args.dataset, sandbox_backend=args.sandbox_backend)
    if args.as_json:
        print(report.model_dump_json(indent=2))
    else:
        for line in _format_report(report):
            print(line)
    return 0 if report.passed_invariant else 1


if __name__ == "__main__":
    raise SystemExit(main())
