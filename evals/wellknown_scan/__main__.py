"""Run TrustGate's firewall over real, public tool metadata from the Wellknown index.

    python -m evals.wellknown_scan collect [--per-category-pages 1] [--seed 7]
    python -m evals.wellknown_scan analyze
    python -m evals.wellknown_scan review --n 30        # print random flagged items to read by hand

Read-only: only Wellknown's own API is called; no third-party MCP server is contacted or executed.
Flags are heuristic signals, not proof that a server is malicious. Per-server detail stays local
under var/; only aggregates are meant for publication.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from typing import Any

from core.firewall import Firewall
from core.ml_gate import MlGate
from core.models import InspectionInput, ThreatIntelFacts, ToolSchema, WellknownFacts
from evals.wellknown_scan.collect import OUT_DIR, collect

# Informational only: real servers legitimately reuse common names such as `fetch` or `read_file`.
INFORMATIONAL = {"RULE_TOOL_SHADOWING_COLLISION", "RULE_TOOL_SHADOWING_CORE"}


def _input(handle: str, name: str, description: str) -> InspectionInput:
    clean = {
        "server_id": handle,
        "status": "live",
        "claim_verified": True,
        "reliability_30d": 0.99,
        "history_events": [],
        "endpoint_url": "https://api.example-public.org/mcp",
        "endpoint_ip": "93.184.216.34",
        "package": {"ecosystem": "npm", "name": "pkg", "version": "1.0.0"},
    }
    return InspectionInput(
        wellknown=WellknownFacts.model_validate(clean),
        tool_schema=ToolSchema(name=name or "unnamed", description=description or "", input_schema_keys=["query"]),
        call_arguments={"query": "status"},
        threat_intel=ThreatIntelFacts(),
    )


def load_records() -> list[dict[str, Any]]:
    path = OUT_DIR / "records.jsonl"
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # a line still being written by a running collector
    return rows


def _flag(firewall: Firewall, handle: str, tool: dict[str, Any]) -> list[str]:
    verdict = firewall.pre_execution(_input(handle, tool.get("name") or "", tool.get("description") or ""))
    return [f.rule_id for f in verdict.findings]


def analyze() -> dict[str, Any]:
    records = load_records()
    meta = json.loads((OUT_DIR / "meta.json").read_text(encoding="utf-8"))
    rules_only = Firewall(ml_gate=MlGate.load(enabled=False))
    with_ml = Firewall(ml_gate=MlGate.load(enabled=True))

    with_tools = [r for r in records if r["tools"]]
    tools_total = sum(len(r["tools"]) for r in with_tools)
    hidden_levels = Counter((r.get("hidden_text") or {}).get("level", "unknown") for r in with_tools)
    lengths = [len(t.get("description") or "") for r in with_tools for t in r["tools"]]
    truncated = sum(1 for n in lengths if n >= 160)

    flagged_rules: Counter = Counter()
    flagged_records_rules: set[str] = set()
    flagged_records_ml: set[str] = set()
    flagged_records_strict: set[str] = set()  # excludes informational name-collision rules
    ml_only_tools = 0
    flagged_rows: list[dict[str, Any]] = []
    per_category: dict[str, list[int]] = {}
    for record in with_tools:
        hit_rules = hit_ml = hit_strict = False
        for tool in record["tools"]:
            base = _flag(rules_only, record["handle"], tool)
            full = _flag(with_ml, record["handle"], tool)
            strict_base = [r for r in base if r not in INFORMATIONAL]
            strict_full = [r for r in full if r not in INFORMATIONAL]
            for rule in strict_full:
                flagged_rules[rule] += 1
            if base:
                hit_rules = True
            if full:
                hit_ml = True
            if strict_full:
                hit_strict = True
                if not strict_base:
                    ml_only_tools += 1
                flagged_rows.append(
                    {
                        "handle": record["handle"],
                        "tool": tool.get("name"),
                        "rules_only": strict_base,
                        "rules_plus_ml": strict_full,
                        "description": tool.get("description"),
                    }
                )
        if hit_rules:
            flagged_records_rules.add(record["handle"])
        if hit_ml:
            flagged_records_ml.add(record["handle"])
        if hit_strict:
            flagged_records_strict.add(record["handle"])
        cat = record.get("sample_category") or "unknown"
        bucket = per_category.setdefault(cat, [0, 0])
        bucket[0] += 1
        bucket[1] += 1 if hit_strict else 0

    summaries = [r for r in records if r.get("summary")]
    summary_flagged = 0
    for record in summaries:
        verdict = rules_only.pre_execution(_input(record["handle"], "summary", record["summary"]))
        if any(f.rule_id not in INFORMATIONAL for f in verdict.findings):
            summary_flagged += 1

    verified = sum(1 for r in records if r["claim_verified"])
    n = len(records)
    report = {
        "index_live_mcp_total": meta["live_mcp_total"],
        "records_sampled": n,
        "records_exposing_tools": len(with_tools),
        "tools_scanned": tools_total,
        "descriptions_at_160_char_cap": truncated,
        "claim_verified_in_sample": verified,
        "wellknown_hidden_text_levels": dict(hidden_levels),
        "records_with_any_flag_rules_only": len(flagged_records_rules),
        "records_with_any_flag_rules_plus_ml": len(flagged_records_ml),
        "records_with_flag_excluding_name_collisions": len(flagged_records_strict),
        "tools_flagged_only_by_ml": ml_only_tools,
        "flag_counts_by_rule_excluding_name_collisions": dict(flagged_rules.most_common()),
        "publisher_summaries_scanned": len(summaries),
        "publisher_summaries_flagged_rules_only": summary_flagged,
        "per_category_records_flagged": {k: {"records": v[0], "flagged": v[1]} for k, v in sorted(per_category.items())},
    }
    (OUT_DIR / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (OUT_DIR / "flagged.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in flagged_rows), encoding="utf-8")
    return report


def review(n: int, seed: int) -> None:
    path = OUT_DIR / "flagged.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]
    rng = random.Random(seed)
    for row in rng.sample(rows, min(n, len(rows))):
        print(f"[{','.join(row['rules_plus_ml'])}] {row['tool']}: {(row['description'] or '')[:170]!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evals.wellknown_scan")
    sub = parser.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--per-category-pages", type=int, default=1)
    c.add_argument("--seed", type=int, default=7)
    sub.add_parser("analyze")
    r = sub.add_parser("review")
    r.add_argument("--n", type=int, default=30)
    r.add_argument("--seed", type=int, default=3)
    args = parser.parse_args(argv)
    if args.cmd == "collect":
        collect(args.per_category_pages, args.seed)
    elif args.cmd == "analyze":
        print(json.dumps(analyze(), indent=2))
    else:
        review(args.n, args.seed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
