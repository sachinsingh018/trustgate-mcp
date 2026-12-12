"""Cancellation-free constrained SquareCB routing for TrustGate MCP.

Implements the policy of Pandit, Ganguly, Ghosh, "Cancellation-Free Constrained
SquareCB" (arXiv:2611.21880v2). Inverse-gap weighting is applied to the composite
prediction y_hat(a, mu) = f_r(a) + mu * f_c(a), where mu_t is chosen so that the
expected security cost of the played distribution meets the risk budget. Per-arm
online ridge oracles predict operational loss and security cost from the feature
vectors produced by ``candidate_context``.
"""

from __future__ import annotations

import functools
import math
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import numpy as np

N_FEATURES = 11
DEFAULT_GAMMA = 10.0
DEFAULT_LAMBDA = 10.0
DEFAULT_RISK_BUDGET = 0.25

_LATENCY_SCALE_MS = 2000.0
_DRIFT_SCALE = 3.0
_KEV_SCALE = 2.0
_OSV_SCALE = 5.0
_PORT_SCALE = 10.0
_SHODAN_CVE_SCALE = 5.0
_PAUSE_SCALE = 3.0

_BISECTION_STEPS = 30
_TIE_TOL = 1e-12

# Prior weights over the feature layout below (index 0 is the bias term).
_DEFAULT_PRIOR_LOSS = np.array([0.0, 0.5, 0.5, 0.2, 0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
_DEFAULT_PRIOR_COST = np.array([0.05, 0.0, 0.0, 0.1, 0.05, 0.2, 0.5, 0.2, 0.02, 0.1, 0.1])

_SCHEMA = """
CREATE TABLE IF NOT EXISTS optimizer_arms (
    arm_id TEXT PRIMARY KEY,
    n_features INTEGER NOT NULL,
    a_inv_r BLOB NOT NULL,
    a_inv_c BLOB NOT NULL,
    b_r BLOB NOT NULL,
    b_c BLOB NOT NULL,
    n_updates INTEGER NOT NULL,
    last_context BLOB
)
"""

_UPSERT = """
INSERT INTO optimizer_arms (arm_id, n_features, a_inv_r, a_inv_c, b_r, b_c, n_updates, last_context)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(arm_id) DO UPDATE SET
    n_features = excluded.n_features,
    a_inv_r = excluded.a_inv_r,
    a_inv_c = excluded.a_inv_c,
    b_r = excluded.b_r,
    b_c = excluded.b_c,
    n_updates = excluded.n_updates,
    last_context = excluded.last_context
"""


def _saturate(count: int, scale: float) -> float:
    if count < 0:
        raise ValueError("counts must be non-negative")
    return min(count / scale, 1.0)


def candidate_context(
    *,
    p50_latency_ms: float | None,
    reliability_30d: float,
    claim_verified: bool,
    status: str,
    history_events: Sequence[str],
    kev_hits: int,
    osv_cves: int,
    shodan_ports: int,
    shodan_cves: int,
    pause_findings: int,
) -> np.ndarray:
    """Feature vector for one candidate server; every entry lies in [0, 1]."""
    if p50_latency_ms is None:
        latency = 1.0
    else:
        if not math.isfinite(p50_latency_ms) or p50_latency_ms < 0:
            raise ValueError("p50_latency_ms must be a non-negative finite number")
        latency = min(p50_latency_ms / _LATENCY_SCALE_MS, 1.0)
    if not math.isfinite(reliability_30d):
        raise ValueError("reliability_30d must be finite")
    unavailability = min(max(1.0 - reliability_30d, 0.0), 1.0)
    drift_events = sum(1 for event in history_events if "drift" in str(event).lower())
    return np.array(
        [
            1.0,
            latency,
            unavailability,
            0.0 if status == "live" else 1.0,
            0.0 if claim_verified else 1.0,
            _saturate(drift_events, _DRIFT_SCALE),
            _saturate(kev_hits, _KEV_SCALE),
            _saturate(osv_cves, _OSV_SCALE),
            _saturate(shodan_ports, _PORT_SCALE),
            _saturate(shodan_cves, _SHODAN_CVE_SCALE),
            _saturate(pause_findings, _PAUSE_SCALE),
        ],
        dtype=np.float64,
    )


@dataclass(frozen=True)
class PolicyResult:
    probabilities: np.ndarray
    mu: float
    mix_weight: float
    expected_cost: float


@dataclass(frozen=True)
class RoutingDecision:
    arm_ids: tuple[str, ...]
    probabilities: tuple[float, ...]
    chosen_index: int
    active_mu: float
    mix_weight: float
    predicted_loss: tuple[float, ...]
    predicted_cost: tuple[float, ...]
    risk_budget: float
    expected_cost: float


@dataclass
class _ArmState:
    A_inv_r: np.ndarray
    A_inv_c: np.ndarray
    b_r: np.ndarray
    b_c: np.ndarray
    n_updates: int = 0
    last_context: np.ndarray | None = None


def _check_arm_id(arm_id: object) -> str:
    if not isinstance(arm_id, str) or not arm_id:
        raise ValueError("arm id must be a non-empty string")
    return arm_id


def _check_arm_ids(arm_ids: Sequence[str]) -> tuple[str, ...]:
    ids = tuple(_check_arm_id(arm) for arm in arm_ids)
    if not ids:
        raise ValueError("arm_ids must not be empty")
    if len(set(ids)) != len(ids):
        raise ValueError("arm_ids must be unique")
    return ids


def _check_unit(value: object, name: str) -> float:
    number = float(value)  # type: ignore[arg-type]
    if not math.isfinite(number):
        raise ValueError(f"{name} must be finite")
    return min(max(number, 0.0), 1.0)


def _sherman_morrison(A_inv: np.ndarray, x: np.ndarray) -> None:
    u = A_inv @ x
    denom = 1.0 + float(x @ u)
    A_inv -= np.multiply.outer(u, u) * (1.0 / denom)


def _blob_array(blob: object, shape: tuple[int, ...]) -> np.ndarray | None:
    if not isinstance(blob, bytes):
        return None
    arr = np.frombuffer(blob, dtype=np.float64)
    if arr.size != math.prod(shape):
        return None
    return arr.reshape(shape).copy()


def _sample_index(probabilities: np.ndarray, rng: np.random.Generator) -> int:
    cdf = np.cumsum(probabilities)
    idx = int(np.searchsorted(cdf, rng.random() * cdf[-1], side="right"))
    return min(idx, probabilities.shape[0] - 1)


class CancellationFreeSquareCBRouter:
    """Constrained SquareCB router over candidate servers with per-arm ridge oracles."""

    def __init__(
        self,
        n_features: int = N_FEATURES,
        *,
        gamma: float = DEFAULT_GAMMA,
        ridge_lambda: float = 1.0,
        cost_cap: float = DEFAULT_LAMBDA,
        db_path: str | Path | None = None,
        prior_loss: np.ndarray | None = None,
        prior_cost: np.ndarray | None = None,
        seed: int | None = None,
    ) -> None:
        if n_features < 1:
            raise ValueError("n_features must be positive")
        if not (math.isfinite(gamma) and gamma >= 0.0):
            raise ValueError("gamma must be a non-negative finite number")
        if not (math.isfinite(ridge_lambda) and ridge_lambda > 0.0):
            raise ValueError("ridge_lambda must be a positive finite number")
        if not (math.isfinite(cost_cap) and cost_cap > 0.0):
            raise ValueError("cost_cap must be a positive finite number")
        self.n_features = int(n_features)
        self.gamma = float(gamma)
        self.ridge_lambda = float(ridge_lambda)
        self.cost_cap = float(cost_cap)
        self._prior_loss = self._resolve_prior(prior_loss, _DEFAULT_PRIOR_LOSS)
        self._prior_cost = self._resolve_prior(prior_cost, _DEFAULT_PRIOR_COST)
        self._rng = np.random.default_rng(seed)
        self._arms: dict[str, _ArmState] = {}
        self._lock = threading.Lock()
        self._persist = db_path is not None
        self._conn: sqlite3.Connection | None = None
        if db_path is not None:
            path = Path(db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(path), check_same_thread=False)
            self._conn.execute(_SCHEMA)
            self._conn.commit()
            self._load_locked()

    # ----- state -----

    def _resolve_prior(self, prior: np.ndarray | None, default: np.ndarray) -> np.ndarray:
        d = self.n_features
        if prior is None:
            return default.copy() if d == N_FEATURES else np.zeros(d)
        arr = np.array(prior, dtype=np.float64)
        if arr.shape != (d,) or not np.all(np.isfinite(arr)):
            raise ValueError(f"prior must be a finite vector of length {d}")
        return arr

    def _state_locked(self, arm_id: str) -> _ArmState:
        state = self._arms.get(arm_id)
        if state is None:
            d = self.n_features
            lam = self.ridge_lambda
            state = _ArmState(
                A_inv_r=np.eye(d) * (1.0 / lam),
                A_inv_c=np.eye(d) * (1.0 / lam),
                b_r=lam * self._prior_loss,
                b_c=lam * self._prior_cost,
            )
            self._arms[arm_id] = state
        return state

    def _parse_row(
        self,
        a_r: object,
        a_c: object,
        b_r: object,
        b_c: object,
        n_updates: object,
        last_context: object,
    ) -> _ArmState | None:
        d = self.n_features
        A_r = _blob_array(a_r, (d, d))
        A_c = _blob_array(a_c, (d, d))
        vb_r = _blob_array(b_r, (d,))
        vb_c = _blob_array(b_c, (d,))
        if A_r is None or A_c is None or vb_r is None or vb_c is None or not isinstance(n_updates, int):
            return None
        ctx: np.ndarray | None = None
        if last_context is not None:
            ctx = _blob_array(last_context, (d,))
            if ctx is None:
                return None
        return _ArmState(A_r, A_c, vb_r, vb_c, n_updates, ctx)

    def _load_locked(self) -> None:
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT arm_id, n_features, a_inv_r, a_inv_c, b_r, b_c, n_updates, last_context FROM optimizer_arms"
        ).fetchall()
        for arm_id, n_feat, a_r, a_c, vb_r, vb_c, n_upd, ctx in rows:
            if n_feat != self.n_features:
                continue
            state = self._parse_row(a_r, a_c, vb_r, vb_c, n_upd, ctx)
            if state is not None:
                self._arms[arm_id] = state

    def _persist_locked(self, arm_ids: Sequence[str]) -> None:
        if not self._persist:
            return
        if self._conn is None:
            raise RuntimeError("optimizer router is closed")
        rows = []
        for arm_id in arm_ids:
            st = self._arms[arm_id]
            ctx_blob = None if st.last_context is None else st.last_context.tobytes()
            rows.append(
                (
                    arm_id,
                    self.n_features,
                    st.A_inv_r.tobytes(),
                    st.A_inv_c.tobytes(),
                    st.b_r.tobytes(),
                    st.b_c.tobytes(),
                    st.n_updates,
                    ctx_blob,
                )
            )
        self._conn.executemany(_UPSERT, rows)
        self._conn.commit()

    def _check_contexts(self, contexts: np.ndarray, k: int) -> np.ndarray:
        X = np.asarray(contexts, dtype=np.float64)
        if X.shape != (k, self.n_features):
            raise ValueError(f"contexts must have shape ({k}, {self.n_features}), got {X.shape}")
        if not np.all(np.isfinite(X)):
            raise ValueError("contexts must be finite")
        return X

    def _predict_locked(self, ids: Sequence[str], X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        k = len(ids)
        f_r = np.empty(k, dtype=np.float64)
        f_c = np.empty(k, dtype=np.float64)
        for i, arm_id in enumerate(ids):
            st = self._state_locked(arm_id)
            x = X[i]
            f_r[i] = x @ (st.A_inv_r @ st.b_r)
            f_c[i] = x @ (st.A_inv_c @ st.b_c)
        np.clip(f_r, 0.0, 1.0, out=f_r)
        np.clip(f_c, 0.0, 1.0, out=f_c)
        return f_r, f_c

    # ----- prediction and policies -----

    def predict(self, arm_ids: Sequence[str], contexts: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        ids = _check_arm_ids(arm_ids)
        X = self._check_contexts(contexts, len(ids))
        with self._lock:
            return self._predict_locked(ids, X)

    def _leader(self, y: np.ndarray, f_c: np.ndarray, *, high: bool) -> int:
        m = float(y.min())
        cand = np.flatnonzero(y <= m + _TIE_TOL * max(1.0, abs(m)))
        if cand.size == 1:
            return int(cand[0])
        pick = int(np.argmax(f_c[cand])) if high else int(np.argmin(f_c[cand]))
        return int(cand[pick])

    def _igw(self, y: np.ndarray, leader: int) -> np.ndarray:
        k = y.shape[0]
        if k == 1:
            return np.ones(1, dtype=np.float64)
        p = 1.0 / (k + self.gamma * np.maximum(y - y[leader], 0.0))
        p[leader] = 0.0
        p[leader] = 1.0 - p.sum()
        return p

    def policy_low(self, f_r: np.ndarray, f_c: np.ndarray, mu: float) -> np.ndarray:
        """Inverse-gap policy at mu; ties among minimizers of y_hat go to the smallest f_c."""
        y = f_r + mu * f_c
        return self._igw(y, self._leader(y, f_c, high=False))

    def policy_high(self, f_r: np.ndarray, f_c: np.ndarray, mu: float) -> np.ndarray:
        """Inverse-gap policy at mu; ties among minimizers of y_hat go to the largest f_c."""
        y = f_r + mu * f_c
        return self._igw(y, self._leader(y, f_c, high=True))

    def played_policy(self, f_r: np.ndarray, f_c: np.ndarray, risk_budget: float) -> PolicyResult:
        f_r = np.asarray(f_r, dtype=np.float64)
        f_c = np.asarray(f_c, dtype=np.float64)
        if f_r.ndim != 1 or f_r.shape != f_c.shape or f_r.size == 0:
            raise ValueError("f_r and f_c must be non-empty vectors of equal length")
        budget = float(risk_budget)

        p0 = self.policy_low(f_r, f_c, 0.0)
        g0 = float(p0 @ f_c)
        if g0 <= budget:
            return PolicyResult(p0, 0.0, 0.0, g0)

        cap = self.cost_cap
        p_cap = self.policy_low(f_r, f_c, cap)
        g_cap = float(p_cap @ f_c)
        if g_cap > budget:
            return PolicyResult(p_cap, cap, 0.0, g_cap)

        lo, hi = 0.0, cap
        for _ in range(_BISECTION_STEPS):
            mid = 0.5 * (lo + hi)
            if float(self.policy_low(f_r, f_c, mid) @ f_c) <= budget:
                hi = mid
            else:
                lo = mid

        a_lo = self._leader(f_r + lo * f_c, f_c, high=False)
        a_hi = self._leader(f_r + hi * f_c, f_c, high=False)
        if a_lo != a_hi:
            denom = float(f_c[a_lo] - f_c[a_hi])
            mu_star = float(f_r[a_hi] - f_r[a_lo]) / denom if abs(denom) > _TIE_TOL else hi
            mu_star = min(max(mu_star, lo), hi)
            p_lo_star = self.policy_low(f_r, f_c, mu_star)
            p_hi_star = self.policy_high(f_r, f_c, mu_star)
            v_low = float(p_lo_star @ f_c)
            v_high = float(p_hi_star @ f_c)
            if v_low < budget < v_high:
                w = (budget - v_low) / (v_high - v_low)
                probs = (1.0 - w) * p_lo_star + w * p_hi_star
                return PolicyResult(probs, mu_star, w, float(probs @ f_c))

        p_hi = self.policy_low(f_r, f_c, hi)
        return PolicyResult(p_hi, hi, 0.0, float(p_hi @ f_c))

    # ----- routing and learning -----

    def select(
        self,
        arm_ids: Sequence[str],
        contexts: np.ndarray,
        risk_budget: float,
        rng: np.random.Generator | None = None,
    ) -> RoutingDecision:
        ids = _check_arm_ids(arm_ids)
        X = self._check_contexts(contexts, len(ids))
        budget = float(risk_budget)
        if not (math.isfinite(budget) and 0.0 <= budget <= 1.0):
            raise ValueError("risk_budget must lie in [0, 1]")
        with self._lock:
            f_r, f_c = self._predict_locked(ids, X)
            for i, arm_id in enumerate(ids):
                self._arms[arm_id].last_context = X[i].copy()
            self._persist_locked(ids)
            policy = self.played_policy(f_r, f_c, budget)
            gen = rng if rng is not None else self._rng
            chosen = _sample_index(policy.probabilities, gen)
        return RoutingDecision(
            arm_ids=ids,
            probabilities=tuple(float(v) for v in policy.probabilities),
            chosen_index=chosen,
            active_mu=policy.mu,
            mix_weight=policy.mix_weight,
            predicted_loss=tuple(float(v) for v in f_r),
            predicted_cost=tuple(float(v) for v in f_c),
            risk_budget=budget,
            expected_cost=policy.expected_cost,
        )

    def update(self, arm_id: str, context: np.ndarray, loss: float, cost: float) -> None:
        arm = _check_arm_id(arm_id)
        x = np.asarray(context, dtype=np.float64)
        if x.shape != (self.n_features,) or not np.all(np.isfinite(x)):
            raise ValueError(f"context must be a finite vector of length {self.n_features}")
        y_loss = _check_unit(loss, "loss")
        y_cost = _check_unit(cost, "cost")
        with self._lock:
            st = self._state_locked(arm)
            _sherman_morrison(st.A_inv_r, x)
            st.b_r += y_loss * x
            _sherman_morrison(st.A_inv_c, x)
            st.b_c += y_cost * x
            st.n_updates += 1
            self._persist_locked((arm,))

    def last_context(self, arm_id: str) -> np.ndarray | None:
        with self._lock:
            st = self._arms.get(arm_id)
            if st is None or st.last_context is None:
                return None
            return st.last_context.copy()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


# ----- synthetic ablation -----

_ABLATION_ARM_IDS = ("server-0", "server-1", "server-2", "server-3")
_ABLATION_P50_MS = (120.0, 350.0, 600.0, 900.0)
_ABLATION_RELIABILITY = (0.99, 0.97, 0.98, 0.999)
_ABLATION_BLOCK_ROUNDS = 50
_ABLATION_NOISE_SD = 0.02
_PRIMAL_DUAL_ETA = 0.2
# Operational loss = normalized p50 latency + unavailability (feature indices 1 and 2).
_TRUE_LOSS_WEIGHTS = np.array([0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])
# Security cost: base 0.02, drift/KEV/OSV/port/CVE signals (indices 5 to 9).
_TRUE_COST_WEIGHTS = np.array([0.02, 0.0, 0.0, 0.0, 0.0, 0.1, 0.4, 0.35, 0.3, 0.5, 0.0])


def _phase_contexts(risk_phase: bool) -> np.ndarray:
    kev = 2 if risk_phase else 0
    drift_events: tuple[str, ...] = ("fingerprint drift",) * 3 if risk_phase else ()
    specs = (
        {"kev_hits": kev, "osv_cves": 0, "shodan_ports": 2, "shodan_cves": 0, "history_events": drift_events},
        {"kev_hits": 0, "osv_cves": 0, "shodan_ports": 0, "shodan_cves": 1, "history_events": ()},
        {"kev_hits": 0, "osv_cves": 3, "shodan_ports": 0, "shodan_cves": 0, "history_events": ()},
        {"kev_hits": 0, "osv_cves": 0, "shodan_ports": 0, "shodan_cves": 0, "history_events": ()},
    )
    rows = [
        candidate_context(
            p50_latency_ms=ms,
            reliability_30d=rel,
            claim_verified=True,
            status="live",
            pause_findings=0,
            **spec,
        )
        for ms, rel, spec in zip(_ABLATION_P50_MS, _ABLATION_RELIABILITY, specs)
    ]
    return np.stack(rows)


@dataclass(frozen=True)
class _Environment:
    rounds: int
    contexts: np.ndarray  # (rounds, K, d)
    true_cost: np.ndarray  # (rounds, K)
    true_loss: np.ndarray  # (rounds, K)
    true_latency: np.ndarray  # (rounds, K)
    obs_cost: np.ndarray  # (rounds, K)
    obs_loss: np.ndarray  # (rounds, K)


@dataclass(frozen=True)
class _Trace:
    cost: np.ndarray  # true expected cost of the played distribution
    realized: np.ndarray  # true cost of the arm actually sampled
    loss: np.ndarray
    latency: np.ndarray


def _build_environment(rounds: int, seed: int) -> _Environment:
    low = _phase_contexts(False)
    risk = _phase_contexts(True)
    risk_rounds = (np.arange(rounds) // _ABLATION_BLOCK_ROUNDS) % 2 == 1
    contexts = np.where(risk_rounds[:, None, None], risk[None], low[None])
    true_cost = np.clip(contexts @ _TRUE_COST_WEIGHTS, 0.0, 1.0)
    true_loss = np.clip(contexts @ _TRUE_LOSS_WEIGHTS, 0.0, 1.0)
    true_latency = np.tile(np.asarray(_ABLATION_P50_MS), (rounds, 1))
    rng = np.random.default_rng(seed)
    obs_cost = np.clip(true_cost + rng.normal(0.0, _ABLATION_NOISE_SD, true_cost.shape), 0.0, 1.0)
    obs_loss = np.clip(true_loss + rng.normal(0.0, _ABLATION_NOISE_SD, true_loss.shape), 0.0, 1.0)
    return _Environment(rounds, contexts, true_cost, true_loss, true_latency, obs_cost, obs_loss)


def _run_squarecb(env: _Environment, budget: float, seed: int) -> tuple[_Trace, np.ndarray]:
    router = CancellationFreeSquareCBRouter(seed=seed)
    rng = np.random.default_rng(seed + 1)
    cost = np.empty(env.rounds)
    realized = np.empty(env.rounds)
    loss = np.empty(env.rounds)
    latency = np.empty(env.rounds)
    mu = np.empty(env.rounds)
    for t in range(env.rounds):
        x_t = env.contexts[t]
        decision = router.select(_ABLATION_ARM_IDS, x_t, budget, rng=rng)
        p = np.asarray(decision.probabilities)
        cost[t] = p @ env.true_cost[t]
        loss[t] = p @ env.true_loss[t]
        latency[t] = p @ env.true_latency[t]
        mu[t] = decision.active_mu
        a = decision.chosen_index
        realized[t] = env.true_cost[t, a]
        router.update(_ABLATION_ARM_IDS[a], x_t[a], env.obs_loss[t, a], env.obs_cost[t, a])
    router.close()
    return _Trace(cost, realized, loss, latency), mu


def _run_primal_dual(env: _Environment, budget: float) -> _Trace:
    router = CancellationFreeSquareCBRouter()
    lam = 0.0
    cost = np.empty(env.rounds)
    loss = np.empty(env.rounds)
    latency = np.empty(env.rounds)
    for t in range(env.rounds):
        x_t = env.contexts[t]
        f_r, f_c = router.predict(_ABLATION_ARM_IDS, x_t)
        a = int(np.argmin(f_r + lam * f_c))
        cost[t] = env.true_cost[t, a]
        loss[t] = env.true_loss[t, a]
        latency[t] = env.true_latency[t, a]
        router.update(_ABLATION_ARM_IDS[a], x_t[a], env.obs_loss[t, a], env.obs_cost[t, a])
        lam = min(max(lam + _PRIMAL_DUAL_ETA * (env.obs_cost[t, a] - budget), 0.0), router.cost_cap)
    router.close()
    return _Trace(cost, cost.copy(), loss, latency)


def _run_static_fastest(env: _Environment) -> _Trace:
    cost = env.true_cost[:, 0].copy()
    return _Trace(cost, cost.copy(), env.true_loss[:, 0].copy(), env.true_latency[:, 0].copy())


def _run_conservative(env: _Environment) -> _Trace:
    idx = np.argmin(env.true_cost, axis=1)
    rows = np.arange(env.rounds)
    cost = env.true_cost[rows, idx]
    return _Trace(cost, cost.copy(), env.true_loss[rows, idx], env.true_latency[rows, idx])


def _policy_summary(name: str, trace: _Trace, budget: float) -> dict:
    overshoot = np.maximum(trace.cost - budget, 0.0)
    cumulative = np.cumsum(overshoot)
    realized_cumulative = np.cumsum(np.maximum(trace.realized - budget, 0.0))
    running_latency = np.cumsum(trace.latency) / np.arange(1, trace.cost.shape[0] + 1)
    return {
        "name": name,
        "cumulative_overshoot": cumulative.tolist(),
        "mean_latency_ms": running_latency.tolist(),
        "violation_ratio": float(np.mean(trace.cost > budget + 1e-9)),
        "final_overshoot": float(cumulative[-1]),
        "realized_cumulative_overshoot": realized_cumulative.tolist(),
        "realized_final_overshoot": float(realized_cumulative[-1]),
        "mean_loss": float(np.mean(trace.loss)),
    }


def _ratio(numerator: float, denominator: float) -> float:
    if denominator > 0.0:
        return numerator / denominator
    if numerator == 0.0:
        return 0.0
    raise ValueError("reduction ratio undefined: zero baseline overshoot with nonzero numerator")


def run_ablation(rounds: int = 500, seed: int = 7) -> dict:
    """Deterministic comparison of SquareCB, primal-dual, and static routing on synthetic servers.

    Primal-dual uses the same ridge oracles with greedy argmin of f_r + lam * f_c and projected
    dual ascent lam <- clip(lam + eta * (c_obs - b), 0, Lambda) with eta = 0.2.
    """
    if rounds < 1:
        raise ValueError("rounds must be positive")
    budget = DEFAULT_RISK_BUDGET
    env = _build_environment(rounds, seed)
    sq_trace, mu = _run_squarecb(env, budget, seed)
    pd_trace = _run_primal_dual(env, budget)
    static_trace = _run_static_fastest(env)
    conservative = _run_conservative(env)

    sq = _policy_summary("Cancellation-Free SquareCB", sq_trace, budget)
    pd = _policy_summary("Primal-Dual", pd_trace, budget)
    static = _policy_summary("Static Lowest-Latency", static_trace, budget)
    return {
        "rounds": rounds,
        "seed": seed,
        "risk_budget": budget,
        "n_arms": len(_ABLATION_ARM_IDS),
        "policies": [sq, pd, static],
        "mu_trajectory": mu.tolist(),
        "conservative_safe_mean_loss": float(np.mean(conservative.loss)),
        "reduction_vs_primal_dual": _ratio(sq["final_overshoot"], pd["final_overshoot"]),
        "reduction_vs_static": _ratio(sq["final_overshoot"], static["final_overshoot"]),
        "realized_reduction_vs_primal_dual": _ratio(
            sq["realized_final_overshoot"], pd["realized_final_overshoot"]
        ),
        "realized_reduction_vs_static": _ratio(
            sq["realized_final_overshoot"], static["realized_final_overshoot"]
        ),
    }


@functools.lru_cache(maxsize=1)
def cached_ablation() -> dict:
    return run_ablation()
