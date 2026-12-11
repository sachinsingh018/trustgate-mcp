"""Append eval snapshots to evals/history.json for the self-improvement progression chart."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from core.config import PROJECT_ROOT
from evals.metrics import compute_report
from evals.runner import load_dataset, run_eval

HISTORY_PATH = Path(PROJECT_ROOT) / "evals" / "history.json"
DATASET_PATH = Path(PROJECT_ROOT) / "evals" / "golden_cases.json"


def _load(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("snapshots", []))


def snapshot(round_no: int, phase: str, new_rules_added: int, *, dataset: Path = DATASET_PATH) -> dict[str, Any]:
    """Run the dataset and return one snapshot. bypasses_caught counts this round's adversarial cases not allowed."""
    report, results = run_eval(dataset)
    ids = {case.id for case in load_dataset(dataset)}
    start = 31 + 10 * (round_no - 1)
    round_ids = {f"ADV-{n:03d}" for n in range(start, start + 10)} & ids
    caught = sum(
        1 for item in results if item.case_id in round_ids and item.actual_action == item.expected_action
    )
    return {
        "round": round_no,
        "phase": phase,
        "total_cases": report.total_cases,
        "policy_f1": report.policy_f1,
        "benign_precision": report.benign_precision,
        "adversarial_recall": report.adversarial_recall,
        "false_clearance_rate": report.false_clearance_rate,
        "bypasses_caught": caught,
        "bypasses_total": len(round_ids),
        "new_rules_added": new_rules_added,
        "failing_case_ids": list(report.failing_case_ids),
    }


def append(entry: dict[str, Any], path: Path = HISTORY_PATH) -> None:
    snapshots = _load(path)
    snapshots.append(entry)
    path.write_text(json.dumps({"version": "1.0.0", "snapshots": snapshots}, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m evals.history")
    parser.add_argument("--round", type=int, required=True, dest="round_no")
    parser.add_argument("--phase", choices=("before", "after"), required=True)
    parser.add_argument("--new-rules", type=int, default=0)
    args = parser.parse_args()
    entry = snapshot(args.round_no, args.phase, args.new_rules)
    append(entry)
    print(json.dumps(entry))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
