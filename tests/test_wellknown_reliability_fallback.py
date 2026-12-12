"""Regression: search rows carry no reliability30d, so every resolved candidate scored trust 0.0.

Wellknown's search endpoint returns `signals.availability` and `claimVerified`; the full 30 day
`reliability30d` block lives on the detail record under `observed`. Both shapes must be read.
"""
from __future__ import annotations

from intel.wellknown import _map_candidate


def _row(**extra: object) -> dict:
    return {"id": "ag_1", "handle": "h", "name": "n", "status": "live", **extra}


def test_search_row_falls_back_to_availability_signal() -> None:
    candidate = _map_candidate(_row(signals={"availability": 1, "lexical": 0.5}))
    assert candidate is not None
    assert candidate.reliability_30d == 1.0


def test_detail_record_reads_observed_reliability_block() -> None:
    candidate = _map_candidate(_row(observed={"reliability30d": {"successRate": 0.8, "p50Ms": 40}}))
    assert candidate is not None
    assert candidate.reliability_30d == 0.8
    assert candidate.p50_latency_ms == 40


def test_explicit_reliability_beats_the_signal_fallback() -> None:
    candidate = _map_candidate(_row(reliability30d=0.5, signals={"availability": 1}))
    assert candidate is not None
    assert candidate.reliability_30d == 0.5


def test_no_data_still_fails_closed_to_zero() -> None:
    candidate = _map_candidate(_row())
    assert candidate is not None
    assert candidate.reliability_30d == 0.0
