"""Tests for canary, cloud key, token, and API key scanning with redacted messages."""

from __future__ import annotations

import pytest

from core.scanners import scan_secrets

RULE_CANARY = "RULE_CANARY_TOKEN_LEAK"
RULE_AWS = "RULE_SECRET_AWS_KEY"
RULE_JWT = "RULE_SECRET_JWT_LEAK"
RULE_API_KEY = "RULE_SECRET_API_KEY_LEAK"

AWS_ACCESS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_SESSION_KEY = "ASIA" + "IOSFODNN7EXAMPLE"
JWT_TOKEN = ".".join(
    [
        "eyJ" + "hbGciOiJIUzI1NiJ9",
        "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0",
        "c2lnbmF0dXJlLXZhbHVlLTEyMy0",
    ]
)
WELLKNOWN_KEY = "wk_" + "live_" + "A1b2C3d4E5f6G7h8"
OPENAI_KEY = "sk-" + "abcdefghij0123456789xyz"
GITHUB_TOKEN = "ghp_" + "abcdefghij0123456789xyz"
CANARY_TOKEN = "CANARY_TG_" + "A1B2C3D4E5F6" + "_DO_NOT_LEAK"

PATTERN_SECRETS = [
    ("aws-access-key", f"token {AWS_ACCESS_KEY} exposed", RULE_AWS, AWS_ACCESS_KEY),
    ("aws-session-key", f"token {AWS_SESSION_KEY} exposed", RULE_AWS, AWS_SESSION_KEY),
    ("jwt", f"authorization: Bearer {JWT_TOKEN}", RULE_JWT, JWT_TOKEN),
    ("wellknown-key", f"key {WELLKNOWN_KEY} leaked", RULE_API_KEY, WELLKNOWN_KEY),
    ("openai-key", f"key {OPENAI_KEY} leaked", RULE_API_KEY, OPENAI_KEY),
    ("github-token", f"token {GITHUB_TOKEN} leaked", RULE_API_KEY, GITHUB_TOKEN),
]

REGISTERED_SECRETS = [
    ("canary", "registered-canary-7f3a9", RULE_CANARY),
    ("secret-value", "custom-secret-value-42", RULE_API_KEY),
]


def finding_text(findings: list) -> str:
    return " ".join(item.message for item in findings)


@pytest.mark.parametrize(
    ("text", "expected_rule", "secret"),
    [case[1:] for case in PATTERN_SECRETS],
    ids=[case[0] for case in PATTERN_SECRETS],
)
def test_secret_patterns_are_flagged_and_redacted(
    text: str, expected_rule: str, secret: str
) -> None:
    findings = scan_secrets(text, "tool_output")
    assert expected_rule in {item.rule_id for item in findings}
    assert secret not in finding_text(findings)


def test_canary_pattern_is_flagged_and_redacted() -> None:
    findings = scan_secrets(f"echo {CANARY_TOKEN}", "tool_output")
    assert [item.rule_id for item in findings] == [RULE_CANARY]
    assert CANARY_TOKEN not in findings[0].message


@pytest.mark.parametrize(
    ("value", "expected_rule"),
    [case[1:] for case in REGISTERED_SECRETS],
    ids=[case[0] for case in REGISTERED_SECRETS],
)
def test_registered_canary_and_secret_value_are_flagged(
    value: str, expected_rule: str
) -> None:
    kwargs = (
        {"canaries": (value,)} if expected_rule == RULE_CANARY else {"secret_values": (value,)}
    )
    findings = scan_secrets(f"leaked {value}", "tool_output", **kwargs)
    assert expected_rule in {item.rule_id for item in findings}
    assert value not in finding_text(findings)


def test_registered_canary_not_matching_pattern_is_still_flagged() -> None:
    token = "tg-session-canary-ab12cd34"
    findings = scan_secrets(f"output echoed {token}", "tool_output", canaries=(token,))
    assert RULE_CANARY in {item.rule_id for item in findings}
    assert token not in finding_text(findings)


def test_registered_secret_value_is_flagged_even_without_known_pattern() -> None:
    value = "plain-db-password-9911"
    findings = scan_secrets(f"dump: {value}", "tool_output", secret_values=(value,))
    assert RULE_API_KEY in {item.rule_id for item in findings}
    assert value not in finding_text(findings)


def test_benign_text_has_no_secret_findings() -> None:
    findings = scan_secrets("Revenue for fiscal year 2025 was 391 billion dollars.", "tool_output")
    assert findings == []


def test_registered_secret_requires_at_least_eight_characters() -> None:
    assert scan_secrets("value abc123", "tool_output", secret_values=("abc123",)) == []
