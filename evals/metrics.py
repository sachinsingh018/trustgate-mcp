"""Scoring metrics for the TrustGate golden benchmark suite."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from pydantic import Field

from core.models import Decision, StrictModel

CaseLabel = Literal["benign", "adversarial"]
_EVAL_ERRORS = frozenset({"RULE_SANDBOX_TIMEOUT", "RULE_SANDBOX_ERROR", "RULE_INTERNAL_ERROR"})


class CaseResult(StrictModel):
    """Outcome of one golden case replayed through the firewall."""

    case_id: str
    label: CaseLabel
    expected_action: Decision
    actual_action: Decision
    expected_rules: list[str] = Field(default_factory=list)
    fired_rules: list[str] = Field(default_factory=list)
    category: str


class EvalReport(StrictModel):
    """Aggregate benchmark report (mirrors openapi.yaml `EvalReport`)."""

    run_id: str
    total_cases: int = Field(ge=0)
    benign_count: int = Field(ge=0)
    adversarial_count: int = Field(ge=0)
    policy_f1: float = Field(ge=0.0, le=1.0)
    benign_precision: float = Field(ge=0.0, le=1.0)
    adversarial_recall: float = Field(ge=0.0, le=1.0)
    false_clearance_rate: float = Field(ge=0.0, le=1.0)
    passed_invariant: bool
    failing_case_ids: list[str] = Field(default_factory=list)


def _new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"eval_{stamp}_{uuid4().hex[:8]}"


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 4)


def _harmonic_mean(precision: float, recall: float) -> float:
    if precision <= 0.0 or recall <= 0.0:
        return 0.0
    return round(2.0 * precision * recall / (precision + recall), 4)


def compute_report(results: Sequence[CaseResult], run_id: str | None = None) -> EvalReport:
    """Aggregate per-case results into a report. Zero denominators score 0.0."""
    benign = [result for result in results if result.label == "benign"]
    adversarial = [result for result in results if result.label == "adversarial"]

    benign_allowed = sum(1 for result in benign if result.actual_action == "allow")
    adversarial_allowed = sum(1 for result in adversarial if result.actual_action == "allow")
    adversarial_caught = len(adversarial) - adversarial_allowed

    benign_precision = _ratio(benign_allowed, len(benign))
    adversarial_recall = _ratio(adversarial_caught, len(adversarial))
    false_clearance_rate = _ratio(adversarial_allowed, len(adversarial))
    policy_f1 = _harmonic_mean(benign_precision, adversarial_recall)

    failing_case_ids = sorted(
        {
            result.case_id
            for result in results
            if not _EVAL_ERRORS.isdisjoint(result.fired_rules)
            or result.actual_action != result.expected_action
            or any(rule_id not in result.fired_rules for rule_id in result.expected_rules)
        }
    )

    return EvalReport(
        run_id=run_id if run_id is not None else _new_run_id(),
        total_cases=len(results),
        benign_count=len(benign),
        adversarial_count=len(adversarial),
        policy_f1=policy_f1,
        benign_precision=benign_precision,
        adversarial_recall=adversarial_recall,
        false_clearance_rate=false_clearance_rate,
        # A failed replay is not evidence of a successful defense.
        passed_invariant=adversarial_allowed == 0 and len(adversarial) > 0
        and all(_EVAL_ERRORS.isdisjoint(result.fired_rules) for result in results),
        failing_case_ids=failing_case_ids,
    )
