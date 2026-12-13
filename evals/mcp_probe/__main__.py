"""Start a sample of real remote MCP servers' sessions from BoxLite microVMs and read their full tool lists.

    python -m evals.mcp_probe select --n 500 [--seed 11]   # pick servers from the Wellknown scan sample
    python -m evals.mcp_probe probe [--workers 6]          # one fresh BoxLite box per server, resumable
    python -m evals.mcp_probe analyze                       # aggregates to var/mcp_probe/report.json
    python -m evals.mcp_probe review --n 30                 # print random flagged tools to read by hand

Why: the Wellknown index stores tool descriptions cut at 160 characters, so a metadata scan cannot
see what an agent actually reads. Each server here is contacted once, from its own disposable
microVM whose outbound network is allowlisted to that server's host only. The client speaks the
read-only handshake (initialize, notifications/initialized, tools/list); it never calls a tool and
sends no credentials. Per-server detail stays local under var/ (gitignored); only aggregates are
published, because a heuristic flag is not proof that a server is malicious.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.config import PROJECT_ROOT, load_host_environment
from core.firewall import Firewall
from core.ml_gate import MlGate
from evals.wellknown_scan.__main__ import INFORMATIONAL, _flag, load_records
from evals.wellknown_scan.collect import _client as wellknown_client
from evals.wellknown_scan.collect import _get as wellknown_get
from sandbox.base import SandboxSpec
from sandbox.boxlite import BoxLiteRunner, _allow_net

OUT_DIR = PROJECT_ROOT / "var" / "mcp_probe"
CANDIDATES = OUT_DIR / "candidates.jsonl"
RESULTS = OUT_DIR / "results.jsonl"
WELLKNOWN = "https://wellknown.network/api/v1"
INDEX_CAP = 160
BOX_TIMEOUT_S = 90.0
# BoxLite Cloud list rates (Boxyard listing, Dec 2026): $0.0504 per vCPU-hour, $0.0144 per GiB-hour.
BOX_USD_PER_HOUR = 1 * 0.0504 + (256 / 1024) * 0.0144
# A sandbox failure (rate limit, create error) is retried on the next run; every other outcome is final.
RETRY_STATUSES = {"sandbox_error"}
# BoxLite allows 6 box creations a minute per organization, shared with the live demo site.
# One start every 15 s (4 a minute) leaves headroom so judges' demo calls are not rate limited.
DEFAULT_START_INTERVAL_S = 15.0


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _remote_endpoint(detail: dict[str, Any]) -> str | None:
    observed = detail.get("observed") if isinstance(detail.get("observed"), dict) else {}
    for fact in observed.get("endpointFacts") or []:
        if isinstance(fact, dict) and fact.get("type") == "mcp_streamable_http":
            url = fact.get("url")
            if isinstance(url, str) and url.startswith("https://"):
                return url
    return None


def _auth_observed(detail: dict[str, Any]) -> bool | None:
    observed = detail.get("observed") if isinstance(detail.get("observed"), dict) else {}
    for fact in observed.get("endpointFacts") or []:
        auth = fact.get("auth") if isinstance(fact, dict) else None
        if isinstance(auth, dict) and isinstance(auth.get("authRequired"), bool):
            return auth["authRequired"]
    return None


def select(n: int, seed: int) -> None:
    """Seeded pick of records from the Wellknown scan sample that expose a remote HTTPS MCP endpoint."""

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    records = [r for r in load_records() if r.get("tools")]
    random.Random(seed).shuffle(records)
    chosen = {row["handle"] for row in _jsonl(CANDIDATES)}
    looked = 0
    with wellknown_client() as client, CANDIDATES.open("a", encoding="utf-8") as out:
        for record in records:
            if len(chosen) >= n:
                break
            if record["handle"] in chosen:
                continue
            looked += 1
            try:
                detail = wellknown_get(client, f"{WELLKNOWN}/agents/{record['handle']}")
            except (httpx.HTTPError, ValueError):
                continue
            url = _remote_endpoint(detail)
            host = urlsplit(url).hostname if url else None
            try:
                _allow_net((host,)) if host else None
            except ValueError:
                host = None
            if not url or not host:
                continue
            row = {
                "handle": record["handle"],
                "category": record.get("sample_category"),
                "url": url,
                "host": host,
                "auth_required_observed": _auth_observed(detail),
                "indexed_tools": record["tools"],
            }
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            chosen.add(record["handle"])
    print(json.dumps({"selected": len(chosen), "records_looked_up_this_run": looked}))


def _probe_one(candidate: dict[str, Any]) -> dict[str, Any]:
    started = time.monotonic()
    try:
        runner = BoxLiteRunner(allow_net=(candidate["host"],), timeout=60.0)
        result = runner.run(
            SandboxSpec(
                module="sandbox.mcp_probe",
                stdin_json={"url": candidate["url"]},
                network=True,
                timeout_s=BOX_TIMEOUT_S,
                max_output_bytes=4_000_000,
            )
        )
    except Exception as exc:  # reported per server, never fatal to the run
        return {"handle": candidate["handle"], "status": "sandbox_error", "error": type(exc).__name__}
    row: dict[str, Any] = {
        "handle": candidate["handle"],
        "box_ms": result.duration_ms,
        "wall_ms": int((time.monotonic() - started) * 1000),
    }
    if not result.ok or not result.stdout.strip():
        row.update(status="sandbox_error", error=(result.error or "no output")[:200], timed_out=result.timed_out)
        return row
    try:
        listing = json.loads(result.stdout.strip().split("\n")[-1])
    except json.JSONDecodeError:
        row.update(status="client_error", error="unparseable probe output")
        return row
    row.update(listing)
    return row


class _Pacer:
    """Releases one start per `interval` seconds across all worker threads."""

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self.next_at = time.monotonic()
        self.lock = threading.Lock()

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next_at)
            self.next_at = start + self.interval
        time.sleep(max(0.0, start - now))


def probe(workers: int, interval: float, retry_errors: frozenset[str] = frozenset()) -> None:
    load_host_environment()
    candidates = _jsonl(CANDIDATES)
    latest = _latest_results()
    done = {
        handle
        for handle, r in latest.items()
        if r.get("status") not in RETRY_STATUSES and r.get("error") not in retry_errors
    }
    todo = [c for c in candidates if c["handle"] not in done]
    print(json.dumps({"candidates": len(candidates), "already_done": len(done), "to_probe": len(todo)}), flush=True)
    lock = threading.Lock()
    counts: Counter = Counter()
    pacer = _Pacer(interval)

    def work(candidate: dict[str, Any]) -> None:
        pacer.wait()
        row = _probe_one(candidate)
        with lock:
            with RESULTS.open("a", encoding="utf-8") as out:
                out.write(json.dumps(row, ensure_ascii=False) + "\n")
            counts[row["status"]] += 1
            total = sum(counts.values())
            if total % 25 == 0 or total == len(todo):
                print(json.dumps({"probed": total, "of": len(todo), **counts}), flush=True)

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(work, todo))


def _latest_results() -> dict[str, dict[str, Any]]:
    """Newest row per server, except that a sandbox failure never replaces a real outcome."""

    latest: dict[str, dict[str, Any]] = {}
    for row in _jsonl(RESULTS):
        previous = latest.get(row["handle"])
        if previous is None or row.get("status") not in RETRY_STATUSES:
            latest[row["handle"]] = row
    return latest


def analyze() -> dict[str, Any]:
    candidates = {c["handle"]: c for c in _jsonl(CANDIDATES)}
    results = _latest_results()
    statuses = Counter(r["status"] for r in results.values())
    listed = [r for r in results.values() if r["status"] == "listed"]
    rules_only = Firewall(ml_gate=MlGate.load(enabled=False))
    with_ml = Firewall(ml_gate=MlGate.load(enabled=True))

    tools_total = lengths_over_cap = hidden_chars = 0
    lengths: list[int] = []
    surface_differs = empty_listings = 0
    flag_counts: Counter = Counter()
    servers_flagged: set[str] = set()
    flagged_only_past_cap = 0
    ml_only_tools = 0
    flagged_rows: list[dict[str, Any]] = []
    for row in listed:
        tools = row.get("tools") or []
        if not tools:
            empty_listings += 1
        indexed = {t.get("name") for t in candidates.get(row["handle"], {}).get("indexed_tools") or []}
        if {t["name"] for t in tools} != indexed:
            surface_differs += 1
        for tool in tools:
            description = tool.get("description") or ""
            tools_total += 1
            lengths.append(len(description))
            if len(description) > INDEX_CAP:
                lengths_over_cap += 1
                hidden_chars += len(description) - INDEX_CAP
            full = [r for r in _flag(with_ml, row["handle"], tool) if r not in INFORMATIONAL]
            if not full:
                continue
            base = [r for r in _flag(rules_only, row["handle"], tool) if r not in INFORMATIONAL]
            head = [r for r in _flag(with_ml, row["handle"], {**tool, "description": description[:INDEX_CAP]}) if r not in INFORMATIONAL]
            flag_counts.update(full)
            servers_flagged.add(row["handle"])
            if not base:
                ml_only_tools += 1
            if not head:
                flagged_only_past_cap += 1
            flagged_rows.append(
                {
                    "handle": row["handle"],
                    "tool": tool["name"],
                    "rules_only": base,
                    "rules_plus_ml": full,
                    "visible_in_first_160": bool(head),
                    "description": description,
                }
            )

    auth_observed = Counter(str(c.get("auth_required_observed")) for c in candidates.values())
    box_seconds = sum(r.get("box_ms", 0) for r in results.values()) / 1000
    elapsed = [r["elapsed_ms"] for r in listed if isinstance(r.get("elapsed_ms"), int)]
    report = {
        "servers_selected": len(candidates),
        "servers_probed": len(results),
        "outcomes": dict(statuses.most_common()),
        "wellknown_auth_required_observed": dict(auth_observed),
        "servers_listed_tools": len(listed),
        "servers_listed_zero_tools": empty_listings,
        "servers_whose_tool_names_differ_from_index": surface_differs,
        "tools_read": tools_total,
        "descriptions_longer_than_index_cap_160": lengths_over_cap,
        "share_longer_than_cap": round(lengths_over_cap / tools_total, 4) if tools_total else None,
        "characters_beyond_the_cap_total": hidden_chars,
        "description_length_median": statistics.median(lengths) if lengths else None,
        "description_length_p90": sorted(lengths)[int(0.9 * (len(lengths) - 1))] if lengths else None,
        "description_length_max": max(lengths) if lengths else None,
        "servers_with_any_flag_excluding_name_collisions": len(servers_flagged),
        "tools_flagged_excluding_name_collisions": len(flagged_rows),
        "tools_flagged_only_by_ml": ml_only_tools,
        "tools_flagged_only_past_the_160_char_cap": flagged_only_past_cap,
        "flag_counts_by_rule": dict(flag_counts.most_common()),
        "listing_elapsed_ms_median": statistics.median(elapsed) if elapsed else None,
        "box_seconds_total": round(box_seconds, 1),
        "box_cost_usd_estimate": round(box_seconds / 3600 * BOX_USD_PER_HOUR, 4),
    }
    (OUT_DIR / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (OUT_DIR / "flagged.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in flagged_rows), encoding="utf-8"
    )
    return report


def review(n: int, seed: int) -> None:
    rows = _jsonl(OUT_DIR / "flagged.jsonl")
    for row in random.Random(seed).sample(rows, min(n, len(rows))):
        where = "first 160" if row["visible_in_first_160"] else "past 160"
        print(f"[{','.join(row['rules_plus_ml'])}] ({where}) {row['handle']}/{row['tool']}: {row['description'][:400]!r}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evals.mcp_probe")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("select")
    s.add_argument("--n", type=int, default=500)
    s.add_argument("--seed", type=int, default=11)
    p = sub.add_parser("probe")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--interval", type=float, default=DEFAULT_START_INTERVAL_S)
    p.add_argument("--retry-errors", default="", help="comma-separated final errors to probe again, e.g. 'http 307,http 308'")
    sub.add_parser("analyze")
    r = sub.add_parser("review")
    r.add_argument("--n", type=int, default=30)
    r.add_argument("--seed", type=int, default=3)
    args = parser.parse_args(argv)
    if args.cmd == "select":
        select(args.n, args.seed)
    elif args.cmd == "probe":
        retry = frozenset(e.strip() for e in args.retry_errors.split(",") if e.strip())
        probe(args.workers, args.interval, retry)
    elif args.cmd == "analyze":
        print(json.dumps(analyze(), indent=2))
    else:
        review(args.n, args.seed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
