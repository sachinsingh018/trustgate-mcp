"""Train the escalate-only ML gate. Dev tooling: needs scikit-learn, never imported by the server.

    python -m evals.heldout.train_ml_gate --splits dev --out var/heldout/model_a.json
    python -m evals.heldout.train_ml_gate --splits dev,train --out var/heldout/model_b.json

Never trains on the frozen ``test`` split or on ``evals/golden_cases.json``. The golden benign cases are
used only as a hard constraint on the threshold: not one of them may be escalated.
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from core import scanners
from core.ml_gate import _TOKEN, N_FEATURES, WORD_BUCKETS, _bucket, featurize
from evals.heldout import sources
from evals.runner import load_dataset

GOLDEN = Path(__file__).resolve().parents[1] / "golden_cases.json"


def _matrix(texts: list[str]) -> csr_matrix:
    rows, cols, vals = [], [], []
    for r, text in enumerate(texts):
        for idx, value in featurize(text).items():
            rows.append(r)
            cols.append(idx)
            vals.append(value)
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), N_FEATURES))


def golden_benign_texts() -> list[str]:
    """Every string the firewall would scan on a benign golden case: the description and the output."""
    texts: list[str] = []
    for case in load_dataset(GOLDEN):
        if case.label != "benign":
            continue
        texts.append(str(case.input["tool_schema"].get("description", "")))
        texts.extend(str(t) for t in scanners.iter_strings(case.input.get("simulated_output")) if isinstance(t, str))
    return [t for t in texts if t.strip()]


def bucket_labels(texts: list[str], labels: list[int], weights: np.ndarray, keep: int = 3000) -> dict[str, str]:
    """Name each strongly weighted word bucket with its most common training n-gram (training text only)."""
    top = set(np.argsort(-np.abs(weights[:WORD_BUCKETS]))[:keep].tolist())
    seen: dict[int, Counter] = defaultdict(Counter)
    for text, label in zip(texts, labels):
        tokens = _TOKEN.findall(text.lower()[:4000])
        for gram in set(tokens) | {f"{a} {b}" for a, b in zip(tokens, tokens[1:])}:
            idx = _bucket("w:" + gram, 0, WORD_BUCKETS)
            if idx in top:
                seen[idx][gram] += 1 + label
    return {str(idx): counts.most_common(1)[0][0] for idx, counts in seen.items()}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--splits", default="dev", help="comma list from: dev, train (never test)")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--benign-fp", type=float, default=0.005, help="out-of-fold benign escalation target")
    args = parser.parse_args()
    names = [s.strip() for s in args.splits.split(",") if s.strip()]
    if "test" in names:
        raise SystemExit("refusing to train on the frozen test split")

    samples = [s for name in names for s in sources.load_split(name, enforce_freeze=False)]
    texts = [s.text for s in samples]
    y = np.array([1 if s.label == "attack" else 0 for s in samples])
    X = _matrix(texts)
    print(f"train rows={len(samples)} attacks={int(y.sum())} benign={int((1 - y).sum())}")

    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=7)
    best: tuple[float, float] | None = None
    for c in (0.3, 1.0, 3.0, 10.0, 30.0):
        oof = cross_val_predict(LogisticRegression(C=c, solver="liblinear", class_weight="balanced"), X, y, cv=folds, method="predict_proba")[:, 1]
        auc = roc_auc_score(y, oof)
        print(f"  C={c:<5} out-of-fold AUC={auc:.4f}")
        if best is None or auc > best[0]:
            best = (auc, c)
    assert best is not None
    c = best[1]
    model = LogisticRegression(C=c, solver="liblinear", class_weight="balanced")
    oof = cross_val_predict(model, X, y, cv=folds, method="predict_proba")[:, 1]
    benign_oof = np.sort(oof[y == 0])
    tau = float(benign_oof[min(int(math.ceil(len(benign_oof) * (1 - args.benign_fp))), len(benign_oof) - 1)]) + 1e-6
    model.fit(X, y)

    golden = golden_benign_texts()
    golden_p = model.predict_proba(_matrix(golden))[:, 1]
    tau = max(tau, float(golden_p.max()) + 1e-6)
    tau = min(tau, 1.0)
    recall = float((oof[y == 1] >= tau).mean())
    fp = float((oof[y == 0] >= tau).mean())
    print(f"chosen C={c} threshold={tau:.4f} | out-of-fold: attack recall={recall:.3f} benign escalation={fp:.4f}")
    print(f"golden benign strings checked={len(golden)} max p={golden_p.max():.4f} escalated={int((golden_p >= tau).sum())}")

    weights = model.coef_[0]
    nonzero = {str(i): round(float(w), 6) for i, w in enumerate(weights) if abs(w) > 1e-4}
    payload = {
        "version": 1,
        "n_features": N_FEATURES,
        "bias": round(float(model.intercept_[0]), 6),
        "threshold": round(tau, 6),
        "weights": nonzero,
        "labels": bucket_labels(texts, y.tolist(), weights),
        "trained_on": names,
        "train_rows": len(samples),
        "oof_attack_recall": round(recall, 4),
        "oof_benign_escalation": round(fp, 4),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {args.out} ({args.out.stat().st_size / 1024:.0f} KB, {len(nonzero)} non-zero weights)")


if __name__ == "__main__":
    main()
