from __future__ import annotations

import json
import math
import statistics
import time

import numpy as np
import pytest

from core.optimizer import (
    N_FEATURES,
    CancellationFreeSquareCBRouter,
    candidate_context,
    cached_ablation,
    run_ablation,
)

ARMS = ("fast", "mid", "safe")


def _ctx(**overrides: object) -> np.ndarray:
    kwargs: dict[str, object] = {
        "p50_latency_ms": 200.0,
        "reliability_30d": 0.99,
        "claim_verified": True,
        "status": "live",
        "history_events": (),
        "kev_hits": 0,
        "osv_cves": 0,
        "shodan_ports": 0,
        "shodan_cves": 0,
        "pause_findings": 0,
    }
    kwargs.update(overrides)
    return candidate_context(**kwargs)  # type: ignore[arg-type]


def test_candidate_context_is_bounded_and_treats_missing_latency_as_worst() -> None:
    vec = _ctx(p50_latency_ms=None, kev_hits=500, osv_cves=500, status="down", claim_verified=False)
    assert vec.shape == (N_FEATURES,)
    assert vec.dtype == np.float64
    assert np.all(vec >= 0.0) and np.all(vec <= 1.0)
    assert vec[1] == 1.0
    assert vec[3] == 1.0
    assert vec[4] == 1.0


def test_candidate_context_rejects_negative_latency() -> None:
    with pytest.raises(ValueError):
        _ctx(p50_latency_ms=-1.0)


def test_played_policy_respects_budget_and_is_a_distribution() -> None:
    router = CancellationFreeSquareCBRouter(n_features=2, seed=0)
    f_r = np.array([0.1, 0.2, 0.9])
    f_c = np.array([0.9, 0.5, 0.0])
    budget = 0.3
    result = router.played_policy(f_r, f_c, budget)
    p = result.probabilities
    assert p.shape == (3,)
    assert np.all(p >= -1e-12)
    assert math.isclose(float(p.sum()), 1.0, abs_tol=1e-9)
    assert result.expected_cost <= budget + 1e-6
    assert math.isclose(result.expected_cost, float(p @ f_c), abs_tol=1e-9)
    assert 0.0 <= result.mix_weight <= 1.0


def test_played_policy_uses_no_mu_when_budget_already_met() -> None:
    router = CancellationFreeSquareCBRouter(n_features=2, seed=0)
    f_r = np.array([0.5, 0.1])
    f_c = np.array([0.0, 0.0])
    result = router.played_policy(f_r, f_c, 0.5)
    assert result.mu == 0.0
    assert result.mix_weight == 0.0


def test_select_rejects_invalid_inputs() -> None:
    router = CancellationFreeSquareCBRouter(n_features=N_FEATURES, seed=0)
    ctx = np.stack([_ctx(), _ctx(), _ctx()])
    with pytest.raises(ValueError):
        router.select((), ctx[:0], 0.25)
    with pytest.raises(ValueError):
        router.select(ARMS, ctx[:2], 0.25)
    with pytest.raises(ValueError):
        router.select(("a", "a", "b"), ctx, 0.25)
    with pytest.raises(ValueError):
        router.select(ARMS, ctx, 1.5)
    bad = ctx.copy()
    bad[0, 0] = math.nan
    with pytest.raises(ValueError):
        router.select(ARMS, bad, 0.25)


def test_select_returns_consistent_decision_and_remembers_context() -> None:
    router = CancellationFreeSquareCBRouter(seed=3)
    ctx = np.stack([_ctx(p50_latency_ms=100.0), _ctx(kev_hits=2), _ctx(osv_cves=4)])
    decision = router.select(ARMS, ctx, 0.25, rng=np.random.default_rng(1))
    assert decision.arm_ids == ARMS
    assert len(decision.probabilities) == len(ARMS)
    assert math.isclose(sum(decision.probabilities), 1.0, abs_tol=1e-9)
    assert 0 <= decision.chosen_index < len(ARMS)
    assert decision.risk_budget == 0.25
    np.testing.assert_allclose(router.last_context("mid"), ctx[1])


def test_update_persists_state_across_router_instances(tmp_path) -> None:
    db = tmp_path / "router.db"
    ctx = _ctx(kev_hits=1)
    first = CancellationFreeSquareCBRouter(db_path=db, seed=0)
    f_r_before, f_c_before = first.predict(("only",), ctx[None, :])
    first.update("only", ctx, loss=1.0, cost=1.0)
    _, f_c_after = first.predict(("only",), ctx[None, :])
    first.close()
    assert f_c_after[0] > f_c_before[0]

    second = CancellationFreeSquareCBRouter(db_path=db, seed=0)
    _, f_c_reloaded = second.predict(("only",), ctx[None, :])
    second.close()
    np.testing.assert_allclose(f_c_reloaded, f_c_after)


def test_update_clips_out_of_range_targets() -> None:
    router = CancellationFreeSquareCBRouter(seed=0)
    ctx = _ctx()
    router.update("arm", ctx, loss=5.0, cost=-3.0)
    loss_ref = CancellationFreeSquareCBRouter(seed=0)
    loss_ref.update("arm", ctx, loss=1.0, cost=0.0)
    np.testing.assert_allclose(
        router.predict(("arm",), ctx[None, :])[0],
        loss_ref.predict(("arm",), ctx[None, :])[0],
    )


def test_run_ablation_schema_and_finite_metrics() -> None:
    rounds = 80
    result = run_ablation(rounds=rounds, seed=7)
    json.dumps(result, allow_nan=False)
    assert result["rounds"] == rounds
    assert result["n_arms"] == 4
    assert result["risk_budget"] == 0.25
    assert len(result["mu_trajectory"]) == rounds
    names = [p["name"] for p in result["policies"]]
    assert names == ["Cancellation-Free SquareCB", "Primal-Dual", "Static Lowest-Latency"]
    for series in result["policies"]:
        assert len(series["cumulative_overshoot"]) == rounds
        assert len(series["mean_latency_ms"]) == rounds
        assert 0.0 <= series["violation_ratio"] <= 1.0
        assert series["final_overshoot"] == series["cumulative_overshoot"][-1]
        assert all(v >= 0.0 for v in series["cumulative_overshoot"])
    assert math.isfinite(result["reduction_vs_primal_dual"])
    assert math.isfinite(result["reduction_vs_static"])


def test_run_ablation_is_deterministic_for_fixed_arguments() -> None:
    assert run_ablation(rounds=40, seed=11) == run_ablation(rounds=40, seed=11)


def test_cached_ablation_matches_default_run_shape() -> None:
    cached = cached_ablation()
    assert cached is cached_ablation()
    assert cached["rounds"] == 500
    assert cached["seed"] == 7
    assert len(cached["policies"]) == 3


def test_ablation_500_rounds_meets_overshoot_and_loss_targets() -> None:
    r = run_ablation(500, 7)
    by_name = {p["name"]: p for p in r["policies"]}
    sq = by_name["Cancellation-Free SquareCB"]
    pd = by_name["Primal-Dual"]
    static = by_name["Static Lowest-Latency"]
    viol_sq = sq["final_overshoot"]
    viol_pd = pd["final_overshoot"]
    viol_static = static["final_overshoot"]
    assert viol_sq <= 0.25 * viol_pd
    assert viol_sq <= 0.10 * viol_static
    assert viol_pd > 0
    assert viol_static > 0
    assert sq["mean_loss"] < r["conservative_safe_mean_loss"]
    # Realized (sampled-arm) overshoot: Definition 6 randomizes to meet b in expectation,
    # so SquareCB keeps a nonzero realized overshoot; it must still beat both baselines.
    real_sq = sq["realized_final_overshoot"]
    assert 0 < real_sq < pd["realized_final_overshoot"]
    assert real_sq < static["realized_final_overshoot"]
    assert pd["realized_final_overshoot"] == viol_pd
    assert static["realized_final_overshoot"] == viol_static
    assert r["realized_reduction_vs_primal_dual"] == real_sq / pd["realized_final_overshoot"]
    for series in r["policies"]:
        assert len(series["cumulative_overshoot"]) == 500
        assert len(series["realized_cumulative_overshoot"]) == 500
        assert len(series["mean_latency_ms"]) == 500
    assert len(r["mu_trajectory"]) == 500


def _three_arm_case() -> tuple[np.ndarray, np.ndarray]:
    # arm 0 risky (lowest f_r, high cost), arm 1 safe, arm 2 neutral.
    f_r = np.array([0.1, 0.3, 0.2])
    f_c = np.array([0.8, 0.2, 0.6])
    return f_r, f_c


def test_definition6_slack_budget_gives_mu_zero() -> None:
    router = CancellationFreeSquareCBRouter(seed=0)
    f_r, f_c = _three_arm_case()
    # g(0) = 0.63 <= 0.7
    result = router.played_policy(f_r, f_c, 0.7)
    assert result.mu == 0.0
    assert result.mix_weight == 0.0
    np.testing.assert_array_equal(result.probabilities, router.policy_low(f_r, f_c, 0.0))


def test_definition6_clamps_mu_to_cost_cap_when_all_arms_exceed_budget() -> None:
    router = CancellationFreeSquareCBRouter(seed=0)
    f_r = np.array([0.1, 0.3, 0.2])
    f_c = np.array([0.9, 0.8, 0.7])
    result = router.played_policy(f_r, f_c, 0.5)
    assert result.mu == router.cost_cap
    assert result.mix_weight == 0.0
    np.testing.assert_array_equal(result.probabilities, router.policy_low(f_r, f_c, router.cost_cap))


def test_definition6_downward_jump_mixes_leaders_at_switch_point() -> None:
    router = CancellationFreeSquareCBRouter(seed=0)
    f_r, f_c = _three_arm_case()
    # Leader switches from arm 0 to arm 1 at mu* = 1/3; V_c(p_low(mu*)) = 0.52 < 0.53 < 0.54 = V_c(p_high(mu*)).
    budget = 0.53
    result = router.played_policy(f_r, f_c, budget)
    mu_star = (f_r[1] - f_r[0]) / (f_c[0] - f_c[1])
    assert abs(result.mu - mu_star) < 1e-9
    assert 0.0 < result.mix_weight < 1.0
    assert abs(float(result.probabilities @ f_c) - budget) < 1e-9
    p_low = router.policy_low(f_r, f_c, result.mu)
    p_high = router.policy_high(f_r, f_c, result.mu)
    w = result.mix_weight
    np.testing.assert_allclose(result.probabilities, w * p_high + (1.0 - w) * p_low, atol=1e-12)


def test_policy_tie_break_sends_leader_mass_by_cost() -> None:
    router = CancellationFreeSquareCBRouter(seed=0)
    # arms 0 and 1 tie at y = 1.0 when mu = 1.0; arm 2 is strictly above.
    f_r = np.array([0.5, 0.75, 0.9])
    f_c = np.array([0.5, 0.25, 0.5])
    p_low = router.policy_low(f_r, f_c, 1.0)
    p_high = router.policy_high(f_r, f_c, 1.0)
    p_c = 1.0 / (3.0 + router.gamma * 0.4)
    tied_non_leader = 1.0 / 3.0
    leader = 1.0 - tied_non_leader - p_c
    # policy_low: leader is the smaller-cost tied arm (1); arm 0 is the non-leader.
    assert abs(p_low[1] - leader) < 1e-9
    assert abs(p_low[0] - tied_non_leader) < 1e-9
    assert abs(p_low[2] - p_c) < 1e-9
    # policy_high: leader is the larger-cost tied arm (0); arm 1 is the non-leader.
    assert abs(p_high[0] - leader) < 1e-9
    assert abs(p_high[1] - tied_non_leader) < 1e-9
    assert abs(p_high[2] - p_c) < 1e-9


def test_sherman_morrison_matches_batch_ridge_solution() -> None:
    rng = np.random.default_rng(42)
    d = 5
    lam = 0.7
    prior_loss = rng.uniform(0.0, 1.0, d)
    prior_cost = rng.uniform(0.0, 1.0, d)
    router = CancellationFreeSquareCBRouter(
        d, ridge_lambda=lam, prior_loss=prior_loss, prior_cost=prior_cost, seed=0
    )
    X = rng.uniform(0.0, 1.0, (50, d))
    y_loss = rng.uniform(0.0, 1.0, 50)
    y_cost = rng.uniform(0.0, 1.0, 50)
    for x, yl, yc in zip(X, y_loss, y_cost):
        router.update("arm", x, loss=float(yl), cost=float(yc))
    st = router._arms["arm"]
    A = lam * np.eye(d) + X.T @ X
    theta_loss = np.linalg.solve(A, lam * prior_loss + X.T @ y_loss)
    theta_cost = np.linalg.solve(A, lam * prior_cost + X.T @ y_cost)
    np.testing.assert_allclose(st.A_inv_r, np.linalg.inv(A), atol=1e-8)
    np.testing.assert_allclose(st.A_inv_c, np.linalg.inv(A), atol=1e-8)
    np.testing.assert_allclose(st.A_inv_r @ st.b_r, theta_loss, atol=1e-8)
    np.testing.assert_allclose(st.A_inv_c @ st.b_c, theta_cost, atol=1e-8)
    probe = rng.uniform(0.0, 1.0, (10, d))
    np.testing.assert_allclose(probe @ (st.A_inv_r @ st.b_r), probe @ theta_loss, atol=1e-8)
    np.testing.assert_allclose(probe @ (st.A_inv_c @ st.b_c), probe @ theta_cost, atol=1e-8)


def test_select_median_latency_under_two_milliseconds() -> None:
    rng = np.random.default_rng(5)
    router = CancellationFreeSquareCBRouter(seed=0)
    arm_ids = tuple(f"srv-{i}" for i in range(8))
    contexts = rng.uniform(0.0, 1.0, (8, N_FEATURES))
    for _ in range(20):
        router.select(arm_ids, contexts, 0.25, rng=rng)
    samples = []
    for _ in range(200):
        start = time.perf_counter()
        router.select(arm_ids, contexts, 0.25, rng=rng)
        samples.append(time.perf_counter() - start)
    median = statistics.median(samples)
    print(f"median select latency: {median * 1e3:.4f} ms")
    assert median < 0.002
