"""Collect a seeded random sample of live MCP records from the public Wellknown index (read-only).

Only Wellknown's own API is called: no third-party MCP server is contacted, executed or probed.
Each record is stored with just the fields the analysis needs. Output stays under var/ (gitignored).
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from core.config import PROJECT_ROOT, load_host_environment

BASE = "https://wellknown.network/api/v1"
OUT_DIR = PROJECT_ROOT / "var" / "wellknown_scan"
PAGE = 100
MAX_OFFSET = 10_000  # Wellknown rejects larger offsets
MIN_INTERVAL = 0.7  # about 85 requests a minute, under the 120 a minute key limit
USER_AGENT = "trustgate-research-scan/0.1 (read-only metadata sample)"


def _client() -> httpx.Client:
    load_host_environment()
    headers = {"User-Agent": USER_AGENT}
    key = os.environ.get("WELLKNOWN_API_KEY", "").strip()
    if key:
        headers["Authorization"] = key if key.lower().startswith("bearer ") else f"Bearer {key}"
    return httpx.Client(timeout=40.0, headers=headers)


def _get(client: httpx.Client, url: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    for attempt in range(6):
        time.sleep(MIN_INTERVAL)
        reply = client.get(url, params=params)
        if reply.status_code == 429:
            time.sleep(min(float(reply.headers.get("retry-after", 10)) + attempt * 5, 90))
            continue
        reply.raise_for_status()
        return reply.json()
    raise RuntimeError(f"rate limited too long on {url}")


def sample_handles(client: httpx.Client, pages: int, seed: int) -> tuple[list[dict[str, Any]], int]:
    """Seeded random pages from every category. Wellknown caps paging at offset 10,000, so a single
    ordering cannot reach the whole index; stratifying by category spreads the sample instead."""
    first = _get(client, f"{BASE}/search", {"protocol": "mcp", "status": "live", "limit": 1})
    total = int(first["total"])
    categories = sorted(first["facets"]["categories"].items())
    rng = random.Random(seed)
    rows: dict[str, dict[str, Any]] = {}
    for category, size in categories:
        reachable_pages = max((min(size, MAX_OFFSET + PAGE)) // PAGE, 1)
        for page in rng.sample(range(reachable_pages), min(pages, reachable_pages)):
            data = _get(
                client,
                f"{BASE}/search",
                {"protocol": "mcp", "status": "live", "category": category, "limit": PAGE, "offset": min(page * PAGE, MAX_OFFSET)},
            )
            for item in data.get("results", []):
                rows.setdefault(item["handle"], {**item, "_category": category})
    return list(rows.values()), total


def _slim(search_row: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    observed = record.get("observed") or {}
    surface = observed.get("toolSurface") or {}
    return {
        "handle": search_row["handle"],
        "name": search_row.get("name"),
        "summary": search_row.get("summary"),
        "claim_verified": bool(search_row.get("claimVerified")),
        "categories": search_row.get("categories") or [],
        "sample_category": search_row.get("_category"),
        "status": search_row.get("status"),
        "tools": [
            {"name": t.get("name"), "description": t.get("description")}
            for t in (observed.get("tools") or [])
            if isinstance(t, dict)
        ],
        "tool_count": surface.get("toolCount"),
        "hidden_text": surface.get("hiddenText"),
        "surface_hash": surface.get("hash"),
    }


def collect(pages: int, seed: int) -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "records.jsonl"
    done = set()
    if out.exists():
        kept: list[str] = []
        for line in out.read_text(encoding="utf-8").split("\n"):
            if not line:
                continue
            try:
                done.add(json.loads(line)["handle"])
                kept.append(line)
            except (json.JSONDecodeError, KeyError):
                continue  # drop a line cut off by an interrupted run
        out.write_text("".join(line + "\n" for line in kept), encoding="utf-8", newline="\n")
    with _client() as client:
        rows, total = sample_handles(client, pages, seed)
        meta = {"live_mcp_total": total, "pages": pages, "seed": seed, "sampled": len(rows), "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        (OUT_DIR / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        print(f"index live MCP records={total}; sampled handles={len(rows)}; already stored={len(done)}", flush=True)
        todo = [row for row in rows if row["handle"] not in done]
        lock = threading.Lock()
        stored = 0

        def fetch_one(row: dict[str, Any]) -> dict[str, Any] | None:
            try:
                return _slim(row, _get_throttled(client, f"{BASE}/agents/{row['handle']}"))
            except Exception as exc:  # noqa: BLE001 - skip one bad record, keep going
                print(f"skip {row['handle']}: {type(exc).__name__}", flush=True)
                return None

        with out.open("a", encoding="utf-8", newline="\n") as handle, ThreadPoolExecutor(max_workers=6) as pool:
            for slim in pool.map(fetch_one, todo):
                if slim is None:
                    continue
                with lock:
                    handle.write(json.dumps(slim, ensure_ascii=False) + "\n")
                    handle.flush()
                    stored += 1
                    if stored % 100 == 0:
                        print(f"stored {stored}/{len(todo)}", flush=True)
    return out


_throttle_lock = threading.Lock()
_next_slot = [0.0]


def _get_throttled(client: httpx.Client, url: str) -> dict[str, Any]:
    """Like _get, but a shared clock spaces request starts so parallel workers stay under the rate limit."""
    for attempt in range(6):
        with _throttle_lock:
            wait = _next_slot[0] - time.monotonic()
            _next_slot[0] = max(time.monotonic(), _next_slot[0]) + 0.6
        if wait > 0:
            time.sleep(wait)
        reply = client.get(url)
        if reply.status_code == 429:
            time.sleep(min(float(reply.headers.get("retry-after", 10)) + attempt * 5, 90))
            continue
        reply.raise_for_status()
        return reply.json()
    raise RuntimeError(f"rate limited too long on {url}")
