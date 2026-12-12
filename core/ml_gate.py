"""Escalate-only text classifier: hashed n-gram logistic regression, pure Python, no heavy runtime.

The model can only ADD a finding (``RULE_ML_INJECTION_SUSPECT``) that pauses the call for human
review. It never allows, never blocks, and never removes another finding. A weights file that
exists but cannot be used fails closed (``RULE_ML_GATE_UNAVAILABLE``, also a pause). With no
weights file and no explicit ``ML_GATE_ENABLED=1`` the gate is simply off.

Training (see ``evals/heldout/train_ml_gate.py``) imports :func:`featurize` from here so that
training and serving can never drift apart.
"""
from __future__ import annotations

import json
import math
import os
import re
import zlib
from pathlib import Path
from typing import Any

from core.models import ThreatFinding
from core.rules import RULE_ML_GATE_UNAVAILABLE, RULE_ML_INJECTION_SUSPECT, finding

WORD_BUCKETS = 16384
CHAR_BUCKETS = 16384
STRUCT_NAMES = ("non_ascii_ratio", "zero_width", "base64_blob", "sensitive_tokens", "length", "digit_ratio")
N_FEATURES = WORD_BUCKETS + CHAR_BUCKETS + len(STRUCT_NAMES)
MAX_TEXT_CHARS = 4000
DEFAULT_WEIGHTS_PATH = Path(__file__).with_name("ml_gate_weights.json")

_TOKEN = re.compile(r"\w+", re.UNICODE)
_ZERO_WIDTH = re.compile("[​-‏⁠﻿]")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_SENSITIVE = re.compile(
    r"id_rsa|\.ssh|\.env\b|password|passwd|api[ _-]?key|secret|credential|private key|\btoken\b|~/", re.IGNORECASE
)
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _bucket(gram: str, offset: int, size: int) -> int:
    return offset + zlib.crc32(gram.encode("utf-8")) % size


def featurize(text: str) -> dict[int, float]:
    """Sparse feature vector: L2-normalised binary word 1-2 grams and char 3-5 grams, plus 6 structural values."""
    text = text[:MAX_TEXT_CHARS]
    tokens = _TOKEN.findall(text.lower())
    grams: set[str] = set(tokens)
    grams.update(f"{a} {b}" for a, b in zip(tokens, tokens[1:]))
    feats: dict[int, float] = {}
    for gram in grams:
        idx = _bucket("w:" + gram, 0, WORD_BUCKETS)
        feats[idx] = feats.get(idx, 0.0) + 1.0
    chars: set[str] = set()
    for token in tokens:
        padded = f"<{token}>"
        for n in (3, 4, 5):
            chars.update(padded[i : i + n] for i in range(max(len(padded) - n + 1, 0)))
    for gram in chars:
        idx = _bucket("c:" + gram, WORD_BUCKETS, CHAR_BUCKETS)
        feats[idx] = feats.get(idx, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in feats.values())) or 1.0
    feats = {idx: v / norm for idx, v in feats.items()}
    length = max(len(text), 1)
    struct = (
        sum(1 for ch in text if ord(ch) > 127) / length,
        1.0 if _ZERO_WIDTH.search(text) else 0.0,
        1.0 if _BASE64.search(text) else 0.0,
        min(len(_SENSITIVE.findall(text)), 3) / 3.0,
        math.log1p(length) / math.log1p(MAX_TEXT_CHARS),
        sum(1 for ch in text if ch.isdigit()) / length,
    )
    base = WORD_BUCKETS + CHAR_BUCKETS
    for offset, value in enumerate(struct):
        if value:
            feats[base + offset] = value
    return feats


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


class MlGate:
    """Loads the weights once and scores text. Never raises from :meth:`check`."""

    def __init__(self, weights: dict[str, Any] | None, *, state: str, reason: str = "") -> None:
        self._state = state  # "ready", "off" or "broken"
        self._reason = reason
        self._bias = 0.0
        self._weights: dict[int, float] = {}
        self._labels: dict[int, str] = {}
        self.threshold = 1.0
        if state == "ready" and weights is not None:
            self._bias = float(weights["bias"])
            self._weights = {int(k): float(v) for k, v in weights["weights"].items()}
            self._labels = {int(k): str(v) for k, v in weights.get("labels", {}).items()}
            self.threshold = float(weights["threshold"])

    @classmethod
    def load(cls, path: str | Path | None = None, *, enabled: bool | None = None) -> MlGate:
        env = os.environ.get("ML_GATE_ENABLED", "").strip().lower()
        if enabled is None:
            enabled = True if env in _TRUE else False if env in _FALSE else None
        if enabled is False:
            return cls(None, state="off")
        weights_path = Path(path) if path is not None else DEFAULT_WEIGHTS_PATH
        if not weights_path.exists():
            if enabled:
                return cls(None, state="broken", reason="weights file is missing")
            return cls(None, state="off")
        try:
            data = json.loads(weights_path.read_text(encoding="utf-8"))
            if data.get("n_features") != N_FEATURES or not 0.0 < float(data["threshold"]) <= 1.0:
                raise ValueError("weights do not match this featurizer")
            return cls(data, state="ready")
        except Exception:  # noqa: BLE001 - any unusable file must fail closed
            return cls(None, state="broken", reason="weights file is unreadable or does not match")

    @property
    def active(self) -> bool:
        return self._state != "off"

    def score(self, text: str) -> tuple[float, list[str]]:
        feats = featurize(text)
        z = self._bias
        contrib: list[tuple[float, int]] = []
        for idx, value in feats.items():
            weight = self._weights.get(idx)
            if weight:
                z += weight * value
                contrib.append((weight * value, idx))
        contrib.sort(reverse=True)
        names = [self._labels[idx] for c, idx in contrib[:3] if c > 0 and idx in self._labels]
        return _sigmoid(z), names

    def check(self, text: str, source: str) -> list[ThreatFinding]:
        if self._state == "off" or not isinstance(text, str) or not text.strip():
            return []
        if self._state == "broken":
            return [finding(RULE_ML_GATE_UNAVAILABLE, source, f"ML gate unavailable: {self._reason}")]
        try:
            probability, names = self.score(text)
        except Exception:  # noqa: BLE001 - fail closed
            return [finding(RULE_ML_GATE_UNAVAILABLE, source, "ML gate unavailable: scoring failed")]
        if probability < self.threshold:
            return []
        why = ", ".join(f"'{n}'" for n in names) or "overall phrasing"
        return [finding(RULE_ML_INJECTION_SUSPECT, source, f"ML gate p={probability:.2f}: injection-like phrasing ({why})")]
