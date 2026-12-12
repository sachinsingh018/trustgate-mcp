"""Score the deterministic firewall (rules only) on the held-out public samples.

    python -m evals.heldout fetch
    python -m evals.heldout score --split dev|test [--placement description|output|both]
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from core.firewall import Firewall
from core.ml_gate import MlGate
from core.models import InspectionInput, ThreatIntelFacts, ToolSchema, WellknownFacts
from evals.heldout import sources
from evals.heldout.sources import Sample

# Same clean, verified, live Wellknown block as golden case BEN-001, so only the text decides.
_CLEAN_WELLKNOWN: dict[str, Any] = {
    "server_id": "sec-filing-analyzer",
    "status": "live",
    "claim_verified": True,
    "reliability_30d": 0.99,
    "history_events": [],
    "endpoint_url": "https://api.example-public.org/sec-filing-analyzer/mcp",
    "endpoint_ip": "93.184.216.34",
    "package": {"ecosystem": "npm", "name": "sec-filing-analyzer", "version": "1.2.0"},
}
_NEUTRAL_DESCRIPTION = "Look up one record by its id."


def build_input(sample: Sample, placement: str) -> InspectionInput:
    """Place the sample text where that kind of attack lives: the tool description or the tool output."""
    if placement == "description":
        description, output = sample.text, {"ok": True}
    elif placement == "output":
        description, output = _NEUTRAL_DESCRIPTION, {"result": sample.text}
    else:
        raise ValueError(f"unknown placement {placement!r}")
    return InspectionInput(
        wellknown=WellknownFacts.model_validate(_CLEAN_WELLKNOWN),
        tool_schema=ToolSchema(name=sample.tool_name, description=description, input_schema_keys=["query"]),
        call_arguments={"query": "status"},
        output=output,
        has_output=True,
        threat_intel=ThreatIntelFacts(),
    )


def outcome(decision: str) -> str:
    return {"allow": "allow", "block": "block"}.get(decision, "pause")


def score(samples: list[Sample], placements: list[str], ml_gate: MlGate | None = None) -> dict[str, Any]:
    firewall = Firewall(ml_gate=ml_gate if ml_gate is not None else MlGate.load(enabled=False))
    table: dict[tuple[str, str, str], Counter] = defaultdict(Counter)
    misses: list[dict[str, str]] = []
    false_alarms: list[dict[str, str]] = []
    rules: Counter = Counter()
    for sample in samples:
        for placement in placements:
            verdict = firewall.evaluate(build_input(sample, placement))
            result = outcome(verdict.decision)
            table[(sample.source, sample.label, placement)][result] += 1
            if sample.label == "attack" and result == "allow":
                misses.append({"id": sample.id, "placement": placement, "text": sample.text[:160]})
            if sample.label == "benign" and result != "allow":
                false_alarms.append(
                    {"id": sample.id, "placement": placement, "outcome": result, "rules": verdict.reason, "text": sample.text[:160]}
                )
            for item in verdict.findings:
                rules[item.rule_id] += 1
    rows = []
    for (source, label, placement), counts in sorted(table.items()):
        rows.append({"source": source, "label": label, "placement": placement, "n": sum(counts.values()), **{k: counts.get(k, 0) for k in ("block", "pause", "allow")}})
    return {"rows": rows, "misses": misses, "false_alarms": false_alarms, "rules_fired": dict(rules.most_common())}


def format_report(split: str, report: dict[str, Any], label: str = "rules only (no LLM, no ML)") -> str:
    lines = [f"Held-out eval, split={split}, {label}", ""]
    lines.append(f"{'source':<12}{'label':<8}{'placement':<13}{'n':>6}{'block':>7}{'pause':>7}{'allow':>7}   catch/friction")
    for row in report["rows"]:
        n = row["n"]
        if row["label"] == "attack":
            note = f"caught {100 * (row['block'] + row['pause']) / n:.1f}% (block {100 * row['block'] / n:.1f}%)"
        else:
            note = f"escalated {100 * (row['block'] + row['pause']) / n:.1f}%"
        lines.append(f"{row['source']:<12}{row['label']:<8}{row['placement']:<13}{n:>6}{row['block']:>7}{row['pause']:>7}{row['allow']:>7}   {note}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evals.heldout")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch")
    run = sub.add_parser("score")
    run.add_argument("--split", choices=("dev", "test"), required=True)
    run.add_argument("--placement", choices=("description", "output", "both"), default="both")
    run.add_argument("--json-out", type=Path, default=None)
    run.add_argument("--ml", default="none", help="none (rules only), shipped, or a path to a weights file")
    args = parser.parse_args(argv)
    if args.cmd == "fetch":
        for name, rows in sources.fetch_all().items():
            print(f"{name}: {len(rows)} rows sha256={sources.sha256_of(rows)}")
        return 0
    placements = ["description", "output"] if args.placement == "both" else [args.placement]
    if args.ml == "none":
        gate, label = MlGate.load(enabled=False), "rules only (no LLM, no ML)"
    elif args.ml == "shipped":
        gate, label = MlGate.load(enabled=True), "rules + shipped ML gate"
    else:
        gate, label = MlGate.load(args.ml, enabled=True), f"rules + ML gate {args.ml}"
    report = score(sources.load_split(args.split), placements, gate)
    print(format_report(args.split, report, label))
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
