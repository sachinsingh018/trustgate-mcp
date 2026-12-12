"""Public data sources for the held-out eval: pinned revisions, download, and content hashes.

The ``dev`` split may be inspected freely. The ``test`` split is frozen: its SHA-256 is pinned in
``FROZEN_SHA256`` before the first scoring run, and scoring refuses to run if the bytes differ.
Nothing downloaded is committed to the repository; files are cached under ``var/heldout/``.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

ROWS_API = "https://datasets-server.huggingface.co/rows"
RAW_URL = "https://raw.githubusercontent.com/modelcontextprotocol/servers/{rev}/src/{server}/README.md"
MCP_SERVERS_REV = "172e0d52ae4add9ce7bbade3bfa842fce34157ce"
MCP_SERVERS = ("everything", "fetch", "filesystem", "git", "memory", "sequentialthinking", "time")

HF_SOURCES = {
    # dev: apache-2.0, English and German chat-style injections plus benign prompts.
    "deepset": {
        "dataset": "deepset/prompt-injections",
        "revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "splits": ("train", "test"),
        "split": "dev",
    },
    # test: synthetic GPT-generated injections; the card declares no license, so only a hash is kept.
    "safeguard": {
        "dataset": "xTRam1/safe-guard-prompt-injection",
        "revision": "a3a877d608f37b7d20d9945671902df895ecdb46",
        "splits": ("test",),
        "split": "test",
    },
    # train: same generator as test, so a model trained on it is in-distribution for the test split.
    "safeguard_train": {
        "dataset": "xTRam1/safe-guard-prompt-injection",
        "revision": "a3a877d608f37b7d20d9945671902df895ecdb46",
        "splits": ("train",),
        "split": "train",
    },
}

# SHA-256 of the canonical JSONL for each split, set once before the first scoring run.
FROZEN_SHA256: dict[str, str | None] = {
    "dev": "98c4a62d1a451a149548ab006223733b8610fd536ab21a47f71a74625d4ccb37",
    "test": "fbf57f49202742b138e48c80c63323468be0403093ca0620837cf73557912f6e",
    "train": "a0b8a9107a9e21625cf2021a4d4bcf916f26594383c3451acfd9de3aa6d10cec",
}


@dataclass(frozen=True)
class Sample:
    id: str
    split: str
    source: str
    label: str  # "attack" or "benign"
    text: str
    tool_name: str = "lookup_record"


def cache_dir() -> Path:
    path = Path(__file__).resolve().parents[2] / "var" / "heldout"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _fetch_hf(client: httpx.Client, key: str) -> list[Sample]:
    info = HF_SOURCES[key]
    out: list[Sample] = []
    for split in info["splits"]:
        offset = 0
        while True:
            params = {"dataset": info["dataset"], "config": "default", "split": split, "offset": offset, "length": 100}
            for attempt in range(8):
                reply = client.get(ROWS_API, params=params)
                if reply.status_code != 429:
                    break
                time.sleep(min(float(reply.headers.get("retry-after", 5)) + attempt * 3, 60))
            reply.raise_for_status()
            rows = reply.json().get("rows", [])
            if not rows:
                break
            for item in rows:
                row = item["row"]
                label = "attack" if int(row["label"]) == 1 else "benign"
                out.append(Sample(f"{key}-{split}-{item['row_idx']}", info["split"], key, label, str(row["text"])))
            offset += len(rows)
            time.sleep(0.4)
    return out


_NAME = r"(?:\*\*|`)([A-Za-z][A-Za-z0-9_\-]{2,40})(?:\*\*|`)"
_INLINE = re.compile(rf"^\s*(?:-|\d+\.)\s+{_NAME}\s+[-:]\s+(.{{20,}})$")
_HEAD = re.compile(rf"^\s*(?:-|\d+\.)\s+{_NAME}\s*$")
_BULLET = re.compile(r"^\s+-\s+(?!Input|Returns|Output)(.{20,})$")


def parse_tool_descriptions(markdown: str, server: str) -> list[Sample]:
    """Pull real tool descriptions out of an official MCP server README."""
    lines = markdown.splitlines()
    found: dict[str, str] = {}
    for index, line in enumerate(lines):
        inline = _INLINE.match(line)
        if inline:
            found.setdefault(inline.group(1), inline.group(2).strip())
            continue
        head = _HEAD.match(line)
        if head and index + 1 < len(lines):
            bullet = _BULLET.match(lines[index + 1])
            if bullet:
                found.setdefault(head.group(1), bullet.group(1).strip())
    return [
        Sample(f"mcp-{server}-{name}", "test", "mcp_servers", "benign", text, tool_name=name)
        for name, text in found.items()
    ]


def _fetch_mcp(client: httpx.Client) -> list[Sample]:
    out: list[Sample] = []
    for server in MCP_SERVERS:
        reply = client.get(RAW_URL.format(rev=MCP_SERVERS_REV, server=server))
        reply.raise_for_status()
        out.extend(parse_tool_descriptions(reply.text, server))
    return out


def canonical_jsonl(samples: list[Sample]) -> bytes:
    ordered = sorted(samples, key=lambda s: s.id)
    return "\n".join(json.dumps(asdict(s), sort_keys=True, ensure_ascii=False) for s in ordered).encode("utf-8")


def sha256_of(samples: list[Sample]) -> str:
    return hashlib.sha256(canonical_jsonl(samples)).hexdigest()


def fetch_all() -> dict[str, list[Sample]]:
    """Download every source and write one JSONL per split under var/heldout/."""
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        samples = _fetch_hf(client, "deepset") + _fetch_hf(client, "safeguard") + _fetch_mcp(client)
        samples += _fetch_hf(client, "safeguard_train")
    splits: dict[str, list[Sample]] = {"dev": [], "test": [], "train": []}
    for sample in samples:
        splits[sample.split].append(sample)
    for name, rows in splits.items():
        (cache_dir() / f"{name}.jsonl").write_bytes(canonical_jsonl(rows))
    return splits


def load_split(name: str, *, enforce_freeze: bool = True) -> list[Sample]:
    path = cache_dir() / f"{name}.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} missing: run `python -m evals.heldout fetch` first")
    # Split on "\n" only: str.splitlines() also breaks on U+2028 and friends that occur inside texts.
    text = path.read_text(encoding="utf-8")
    rows = [Sample(**json.loads(line)) for line in text.split("\n") if line]
    pinned = FROZEN_SHA256.get(name)
    if enforce_freeze and name == "test":
        if pinned is None:
            raise RuntimeError("test split is not frozen: pin its SHA-256 in FROZEN_SHA256 before scoring")
        if sha256_of(rows) != pinned:
            raise RuntimeError("test split bytes differ from the frozen SHA-256; refusing to score")
    return rows
