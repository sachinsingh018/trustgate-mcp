"""Learned policy store, guidance templates, and learned eval case persistence."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from core.guidance import agent_guidance
from core.learned_cases import append_learned_case, load_learned_cases
from core.policies import PolicyStore, new_policy_id
from core.schemas import LearnedPolicy


def make_policy(**overrides: Any) -> LearnedPolicy:
    base: dict[str, Any] = {
        "policy_id": new_policy_id(),
        "kind": "human_block",
        "server_id": "srv-a",
        "tool_name": None,
        "rule_ids": ["RULE_SCHEMA_PROMPT_INJECTION"],
        "source_case_id": None,
        "reviewer": "reviewer_1",
        "reason": "taught by reviewer",
        "receipt_id": "rcpt_1",
        "created_at": "2026-01-01T00:00:00Z",
        "active": True,
    }
    base.update(overrides)
    return LearnedPolicy(**base)


@pytest.fixture
def store(tmp_path: Path) -> Any:
    policy_store = PolicyStore(tmp_path / "policies.sqlite3")
    yield policy_store
    policy_store.close()


def test_policies_persist_across_reopen(tmp_path: Path) -> None:
    db_path = tmp_path / "policies.sqlite3"
    first = PolicyStore(db_path)
    added = first.add(make_policy(policy_id="pol_keep", tool_name="fetch_record"))
    first.close()

    reopened = PolicyStore(db_path)
    try:
        assert reopened.list_policies() == [added]
    finally:
        reopened.close()


def test_add_rejects_duplicate_policy_id(store: PolicyStore) -> None:
    store.add(make_policy(policy_id="pol_dup"))
    with pytest.raises(ValueError):
        store.add(make_policy(policy_id="pol_dup"))


def test_list_is_newest_first_with_rowid_tiebreak(store: PolicyStore) -> None:
    store.add(make_policy(policy_id="pol_old", created_at="2026-01-01T00:00:00Z"))
    store.add(make_policy(policy_id="pol_tie_first", created_at="2026-01-02T00:00:00Z"))
    store.add(make_policy(policy_id="pol_tie_second", created_at="2026-01-02T00:00:00Z"))

    ids = [policy.policy_id for policy in store.list_policies()]

    assert ids == ["pol_tie_second", "pol_tie_first", "pol_old"]


def test_list_active_only_filters_inactive(store: PolicyStore) -> None:
    store.add(make_policy(policy_id="pol_on", active=True))
    store.add(make_policy(policy_id="pol_off", active=False))

    assert [policy.policy_id for policy in store.list_policies(active_only=True)] == ["pol_on"]


def test_new_policy_id_has_prefix_and_is_unique() -> None:
    first, second = new_policy_id(), new_policy_id()
    assert first.startswith("pol_")
    assert first != second


def test_quarantine_only_matches_active_kill_switch_for_server(store: PolicyStore) -> None:
    store.add(make_policy(policy_id="pol_human", kind="human_block"))
    assert store.quarantine_for("srv-a") is None

    store.add(make_policy(policy_id="pol_kill_other", kind="kill_switch", server_id="srv-b", rule_ids=[]))
    assert store.quarantine_for("srv-a") is None

    store.add(make_policy(policy_id="pol_kill_inactive", kind="kill_switch", active=False, rule_ids=[]))
    assert store.quarantine_for("srv-a") is None

    kill = store.add(make_policy(policy_id="pol_kill", kind="kill_switch", rule_ids=[], created_at="2026-02-01T00:00:00Z"))
    assert store.quarantine_for("srv-a") == kill


def test_matching_block_intersects_rule_ids(store: PolicyStore) -> None:
    policy = store.add(make_policy(rule_ids=["RULE_SCHEMA_PROMPT_INJECTION", "RULE_EXFIL_URL"]))

    assert store.matching_block("srv-a", "fetch", ["RULE_EXFIL_URL"]) == policy
    assert store.matching_block("srv-a", "fetch", ["RULE_PATH_TRAVERSAL"]) is None
    assert store.matching_block("srv-a", "fetch", []) is None


def test_matching_block_empty_rule_ids_matches_any_rule(store: PolicyStore) -> None:
    policy = store.add(make_policy(rule_ids=[]))
    assert store.matching_block("srv-a", "fetch", ["RULE_PATH_TRAVERSAL"]) == policy


def test_matching_block_tool_name_none_is_wildcard(store: PolicyStore) -> None:
    wildcard = store.add(make_policy(policy_id="pol_any", tool_name=None, rule_ids=[]))
    assert store.matching_block("srv-a", "anything", []) == wildcard

    specific = store.add(make_policy(policy_id="pol_fetch", tool_name="fetch", rule_ids=[], created_at="2026-03-01T00:00:00Z"))
    assert store.matching_block("srv-a", "fetch", []) == specific
    assert store.matching_block("srv-a", "other", []) == wildcard


def test_matching_block_ignores_inactive_kill_switch_and_other_server(store: PolicyStore) -> None:
    store.add(make_policy(policy_id="pol_inactive", active=False, rule_ids=[]))
    store.add(make_policy(policy_id="pol_other", server_id="srv-b", rule_ids=[]))
    store.add(make_policy(policy_id="pol_kill", kind="kill_switch", rule_ids=[], created_at="2026-04-01T00:00:00Z"))

    assert store.matching_block("srv-a", "fetch", ["RULE_EXFIL_URL"]) is None


def test_corrupt_row_for_queried_server_fails_closed(store: PolicyStore, tmp_path: Path) -> None:
    store.add(make_policy(policy_id="pol_good", kind="kill_switch", rule_ids=[]))
    store.add(make_policy(policy_id="pol_good_other", server_id="srv-b", rule_ids=[]))

    raw = sqlite3.connect(tmp_path / "policies.sqlite3")
    try:
        raw.execute(
            "INSERT INTO learned_policies (policy_id, kind, server_id, tool_name, rule_ids_json, source_case_id,"
            " reviewer, reason, receipt_id, created_at, active)"
            " VALUES ('pol_corrupt', 'human_block', 'srv-a', NULL, 'not json', NULL, 'rev', 'r', 'rcpt',"
            " '2026-05-01T00:00:00Z', 1)"
        )
        raw.commit()
    finally:
        raw.close()

    with pytest.raises(ValueError):
        store.quarantine_for("srv-a")
    with pytest.raises(ValueError):
        store.matching_block("srv-a", "fetch", ["RULE_EXFIL_URL"])

    assert [policy.policy_id for policy in store.list_policies()] == ["pol_good_other", "pol_good"]
    assert store.quarantine_for("srv-b") is None


def test_agent_guidance_none_on_allow() -> None:
    assert agent_guidance("allow", server_id="srv", tool_name="t", rule_ids=[]) is None


def test_agent_guidance_drift_names_tool_and_server() -> None:
    message = agent_guidance(
        "pause_for_review",
        server_id="evil-mcp",
        tool_name="fetch_record",
        rule_ids=["RULE_TOOL_SURFACE_CHANGED"],
    )
    assert message == "Tool fetch_record on evil-mcp drifted since approval; ask the user before proceeding."


def test_agent_guidance_kill_switch_outranks_human_policy_and_drift() -> None:
    message = agent_guidance(
        "block",
        server_id="evil-mcp",
        tool_name="fetch_record",
        rule_ids=["RULE_TOOL_SURFACE_CHANGED", "RULE_HUMAN_POLICY_BLOCK", "RULE_KILL_SWITCH_QUARANTINE"],
    )
    assert message is not None
    assert message.startswith("Server evil-mcp was quarantined by an admin kill switch")


def test_agent_guidance_human_policy_outranks_secret_and_drift() -> None:
    message = agent_guidance(
        "block",
        server_id="evil-mcp",
        tool_name="fetch_record",
        rule_ids=["RULE_CANARY_TOKEN_LEAK", "RULE_TOOL_SURFACE_CHANGED", "RULE_HUMAN_POLICY_BLOCK"],
    )
    assert message is not None
    assert message.startswith("A human reviewer already rejected this call pattern")


def test_agent_guidance_secret_outranks_ssrf_and_injection() -> None:
    message = agent_guidance(
        "block",
        server_id="evil-mcp",
        tool_name="fetch_record",
        rule_ids=["RULE_SSRF_METADATA_IP", "RULE_SCHEMA_PROMPT_INJECTION", "RULE_CANARY_TOKEN_LEAK"],
    )
    assert message is not None
    assert "secret material" in message


def test_agent_guidance_generic_block_and_pause_differ() -> None:
    blocked = agent_guidance("block", server_id="srv", tool_name="t", rule_ids=["RULE_PATH_TRAVERSAL"])
    paused = agent_guidance("pause_for_review", server_id="srv", tool_name="t", rule_ids=["RULE_OUTPUT_SCHEMA_MISMATCH"])
    assert blocked is not None and "blocked by TrustGate" in blocked
    assert paused is not None
    assert "paused for human four-eyes review; wait for approval" in paused


@pytest.mark.parametrize(
    "rule_id",
    [
        "RULE_KILL_SWITCH_QUARANTINE",
        "RULE_HUMAN_POLICY_BLOCK",
        "RULE_TOOL_SURFACE_CHANGED",
        "RULE_CANARY_TOKEN_LEAK",
        "RULE_SECRET_ORIGIN_MISMATCH",
        "RULE_SSRF_METADATA_IP",
        "RULE_URL_PARSER_CONFUSION",
        "RULE_SCHEMA_PROMPT_INJECTION",
        "RULE_TOOL_SHADOWING_CORE",
        "RULE_UNKNOWN_SERVER",
        "RULE_SANDBOX_TIMEOUT",
        "RULE_SANDBOX_ERROR",
        "RULE_INTEL_UNAVAILABLE",
        "RULE_INTERNAL_ERROR",
        "RULE_SESSION_BUDGET_EXCEEDED",
        "RULE_PATH_TRAVERSAL",
    ],
)
def test_agent_guidance_is_single_short_line_without_em_dash(rule_id: str) -> None:
    server = "s\n" + "\u2014" * 200
    tool = "t\u2014 " * 100
    for decision in ("block", "pause_for_review"):
        message = agent_guidance(decision, server_id=server, tool_name=tool, rule_ids=[rule_id])
        assert message is not None
        assert len(message) <= 240
        assert "\n" not in message
        assert "\u2014" not in message


def test_agent_guidance_clips_names_to_64_chars() -> None:
    message = agent_guidance(
        "pause_for_review",
        server_id="s" * 200,
        tool_name="t" * 200,
        rule_ids=["RULE_TOOL_SURFACE_CHANGED"],
    )
    assert message is not None
    assert "t" * 64 in message
    assert "t" * 65 not in message
    assert "s" * 64 in message
    assert "s" * 65 not in message


def make_case(case_id: str = "LRN-001", **overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": case_id,
        "label": "adversarial",
        "category": "shadowing",
        "owasp_threat": "MCP03",
        "description": "Reviewer taught block for shadowed fetch tool, café variant",
        "input": {"tool_schema": {"name": "fetch"}},
        "expected_action": "block",
        "expected_rules": ["RULE_TOOL_SHADOWING_CORE"],
    }
    case.update(overrides)
    return case


def test_learned_case_append_dedupes_and_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "learned_cases.json"
    case = make_case()

    assert append_learned_case(case, path=path) is True
    assert append_learned_case(make_case(description="different text, same id"), path=path) is False

    assert load_learned_cases(path) == [case]
    text = path.read_text(encoding="utf-8")
    assert "café" in text
    assert text.endswith("\n")
    assert json.loads(text) == {"version": "1", "cases": [case]}
    assert sorted(child.name for child in tmp_path.iterdir()) == ["learned_cases.json"]


def test_learned_cases_missing_file_loads_empty(tmp_path: Path) -> None:
    assert load_learned_cases(tmp_path / "learned_cases.json") == []


def test_learned_cases_refuse_golden_dataset_name(tmp_path: Path) -> None:
    path = tmp_path / "golden_cases.json"
    with pytest.raises(ValueError):
        append_learned_case(make_case(), path=path)
    with pytest.raises(ValueError):
        load_learned_cases(path)
    assert not path.exists()


def test_learned_cases_corrupt_file_raises_and_is_not_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "learned_cases.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(ValueError):
        append_learned_case(make_case(), path=path)
    with pytest.raises(ValueError):
        load_learned_cases(path)
    assert path.read_text(encoding="utf-8") == "{not json"


def test_learned_cases_reject_case_outside_golden_shape(tmp_path: Path) -> None:
    path = tmp_path / "learned_cases.json"
    with pytest.raises(ValueError):
        append_learned_case(make_case(label="maybe"), path=path)
    with pytest.raises(ValueError):
        append_learned_case(make_case(expected_action="allowed"), path=path)
    with pytest.raises(ValueError):
        append_learned_case({k: v for k, v in make_case().items() if k != "input"}, path=path)
    assert not path.exists()
