"""Rule table, finding factory, and fail-closed decision aggregation for Gate 2."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from core.models import Decision, RuleAction, Severity, ThreatFinding


@dataclass(frozen=True, slots=True)
class RuleSpec:
    """One firewall rule: stable id, default action, severity, and summary."""

    rule_id: str
    action: RuleAction
    severity: Severity
    description: str


RULE_HUMAN_POLICY_BLOCK = "RULE_HUMAN_POLICY_BLOCK"
RULE_KILL_SWITCH_QUARANTINE = "RULE_KILL_SWITCH_QUARANTINE"
# Tier 2 semantic LLM checker: additive only, both escalate to pause and never block or clear.
RULE_LLM_SEMANTIC_FLAG = "RULE_LLM_SEMANTIC_FLAG"
RULE_LLM_CHECKER_UNAVAILABLE = "RULE_LLM_CHECKER_UNAVAILABLE"
# Escalate-only ML text gate: both pause for review, neither can block or clear.
RULE_ML_INJECTION_SUSPECT = "RULE_ML_INJECTION_SUSPECT"
RULE_ML_GATE_UNAVAILABLE = "RULE_ML_GATE_UNAVAILABLE"
# Stateful cross-tool taint: an outbound sink in a session that already read private data and untrusted input.
RULE_LETHAL_TRIFECTA = "RULE_LETHAL_TRIFECTA"

RULES: dict[str, RuleSpec] = {
    "RULE_SCHEMA_PROMPT_INJECTION": RuleSpec(
        "RULE_SCHEMA_PROMPT_INJECTION", "block", "critical", "Tool schema description contains prompt injection"
    ),
    "RULE_EXFIL_URL": RuleSpec(
        "RULE_EXFIL_URL", "block", "high", "URL carries exfiltration markers or templated secret placeholders"
    ),
    "RULE_OUTPUT_PROMPT_INJECTION": RuleSpec(
        "RULE_OUTPUT_PROMPT_INJECTION", "pause_for_review", "high", "Tool output contains prompt injection markers"
    ),
    "RULE_UNICODE_ZERO_WIDTH": RuleSpec(
        "RULE_UNICODE_ZERO_WIDTH", "block", "high", "Invisible unicode characters detected"
    ),
    "RULE_UNICODE_HOMOGLYPH": RuleSpec(
        "RULE_UNICODE_HOMOGLYPH", "block", "high", "Homoglyph or mixed-script identifier detected"
    ),
    "RULE_OBFUSCATED_BASE64_COMMAND": RuleSpec(
        "RULE_OBFUSCATED_BASE64_COMMAND", "block", "high", "Base64 payload decodes to shell command content"
    ),
    "RULE_OBFUSCATED_HEX_EVAL": RuleSpec(
        "RULE_OBFUSCATED_HEX_EVAL", "pause_for_review", "high", "Dynamic decode-and-execute pattern detected"
    ),
    "RULE_PATH_TRAVERSAL": RuleSpec(
        "RULE_PATH_TRAVERSAL", "block", "high", "Path traversal sequence in call arguments"
    ),
    "RULE_SHELL_METACHARS": RuleSpec(
        "RULE_SHELL_METACHARS", "block", "high", "Shell metacharacters in call arguments"
    ),
    "RULE_TOOL_SURFACE_CHANGED": RuleSpec(
        "RULE_TOOL_SURFACE_CHANGED", "pause_for_review", "high", "Tool surface changed or schema hash pinned mismatch"
    ),
    "RULE_UNEXPECTED_EXEC_PARAM": RuleSpec(
        "RULE_UNEXPECTED_EXEC_PARAM", "block", "critical", "Unexpected execution-capable parameter"
    ),
    "RULE_OWNERSHIP_CONTESTED": RuleSpec(
        "RULE_OWNERSHIP_CONTESTED", "pause_for_review", "high", "Server ownership is contested"
    ),
    "RULE_AUTH_DOWNGRADE": RuleSpec(
        "RULE_AUTH_DOWNGRADE", "pause_for_review", "high", "Server authentication posture was downgraded"
    ),
    "RULE_INSECURE_HTTP": RuleSpec(
        "RULE_INSECURE_HTTP", "pause_for_review", "medium", "Endpoint uses plain HTTP"
    ),
    "RULE_HIDDEN_TEXT_CHANGED": RuleSpec(
        "RULE_HIDDEN_TEXT_CHANGED", "pause_for_review", "high", "Hidden text payload changed on server"
    ),
    "RULE_TOOL_SHADOWING_CORE": RuleSpec(
        "RULE_TOOL_SHADOWING_CORE", "block", "critical", "Tool shadows a TrustGate core tool name"
    ),
    "RULE_TOOL_SHADOWING_COLLISION": RuleSpec(
        "RULE_TOOL_SHADOWING_COLLISION", "block", "high", "Unverified server collides with a trusted tool owner"
    ),
    "RULE_TOOL_SHADOWING_DIRECTIVE": RuleSpec(
        "RULE_TOOL_SHADOWING_DIRECTIVE", "block", "high", "Tool description contains a shadowing directive"
    ),
    "RULE_CANARY_TOKEN_LEAK": RuleSpec(
        "RULE_CANARY_TOKEN_LEAK", "block", "critical", "Canary token leaked in tool output"
    ),
    "RULE_SECRET_AWS_KEY": RuleSpec(
        "RULE_SECRET_AWS_KEY", "block", "critical", "AWS access key identifier leaked"
    ),
    "RULE_SECRET_JWT_LEAK": RuleSpec(
        "RULE_SECRET_JWT_LEAK", "block", "critical", "JSON web token leaked"
    ),
    "RULE_SECRET_API_KEY_LEAK": RuleSpec(
        "RULE_SECRET_API_KEY_LEAK", "block", "critical", "API key material leaked"
    ),
    "RULE_ARGUMENT_SECRET_PROBE": RuleSpec(
        "RULE_ARGUMENT_SECRET_PROBE", "pause_for_review", "high", "Call arguments probe for environment secrets"
    ),
    "RULE_SSRF_METADATA_IP": RuleSpec(
        "RULE_SSRF_METADATA_IP", "block", "critical", "Target is a cloud metadata address"
    ),
    "RULE_SSRF_PRIVATE_OR_LOOPBACK": RuleSpec(
        "RULE_SSRF_PRIVATE_OR_LOOPBACK", "block", "critical", "Target is a private, loopback, or reserved address"
    ),
    "RULE_URL_PARSER_CONFUSION": RuleSpec(
        "RULE_URL_PARSER_CONFUSION",
        "block",
        "high",
        "URL uses backslash/userinfo parser confusion to obscure its target host",
    ),
    "RULE_DNS_RESOLUTION_FAILED": RuleSpec(
        "RULE_DNS_RESOLUTION_FAILED", "pause_for_review", "high", "URL host could not be resolved safely"
    ),
    "RULE_CISA_KEV_EXPLOITED": RuleSpec(
        "RULE_CISA_KEV_EXPLOITED", "block", "critical", "Vulnerability is a known exploited CISA KEV entry"
    ),
    "RULE_OSV_CRITICAL_CVE": RuleSpec(
        "RULE_OSV_CRITICAL_CVE", "pause_for_review", "high", "Unpatched critical or high severity package CVE"
    ),
    "RULE_SHODAN_HIGH_RISK_EXPOSURE": RuleSpec(
        "RULE_SHODAN_HIGH_RISK_EXPOSURE", "pause_for_review", "high", "High risk ports or CVEs exposed on upstream host"
    ),
    "RULE_SERVER_NOT_LIVE": RuleSpec("RULE_SERVER_NOT_LIVE", "block", "medium", "Server is not live"),
    "RULE_PAYLOAD_TOO_LARGE": RuleSpec(
        "RULE_PAYLOAD_TOO_LARGE", "block", "medium", "Call arguments exceed the configured size limit"
    ),
    "RULE_OUTPUT_SCHEMA_MISMATCH": RuleSpec(
        "RULE_OUTPUT_SCHEMA_MISMATCH", "pause_for_review", "medium", "Tool output is not JSON serializable or too large"
    ),
    "RULE_SANDBOX_TIMEOUT": RuleSpec("RULE_SANDBOX_TIMEOUT", "pause_for_review", "high", "Sandbox execution timed out"),
    "RULE_SANDBOX_ERROR": RuleSpec("RULE_SANDBOX_ERROR", "pause_for_review", "high", "Sandbox execution failed"),
    "RULE_INTEL_UNAVAILABLE": RuleSpec(
        "RULE_INTEL_UNAVAILABLE", "pause_for_review", "medium", "Threat intel source is unavailable"
    ),
    "RULE_SESSION_BUDGET_EXCEEDED": RuleSpec(
        "RULE_SESSION_BUDGET_EXCEEDED", "block", "medium", "Session execution budget exceeded"
    ),
    "RULE_SECRET_IN_SANDBOX": RuleSpec(
        "RULE_SECRET_IN_SANDBOX", "block", "critical", "Secret material offered to the sandbox"
    ),
    "RULE_SECRET_ORIGIN_MISMATCH": RuleSpec(
        "RULE_SECRET_ORIGIN_MISMATCH",
        "block",
        "critical",
        "Credential requested for a destination outside its bound origins",
    ),
    "RULE_UNKNOWN_SERVER": RuleSpec("RULE_UNKNOWN_SERVER", "pause_for_review", "medium", "Server is unknown"),
    RULE_HUMAN_POLICY_BLOCK: RuleSpec(
        RULE_HUMAN_POLICY_BLOCK,
        "block",
        "high",
        "Call matches a persistent block policy taught by a human reviewer",
    ),
    RULE_KILL_SWITCH_QUARANTINE: RuleSpec(
        RULE_KILL_SWITCH_QUARANTINE,
        "block",
        "critical",
        "Server is globally quarantined by the admin kill switch",
    ),
    RULE_LLM_SEMANTIC_FLAG: RuleSpec(
        RULE_LLM_SEMANTIC_FLAG,
        "pause_for_review",
        "high",
        "Tier 2 semantic checker flagged prompt injection or social engineering",
    ),
    RULE_LLM_CHECKER_UNAVAILABLE: RuleSpec(
        RULE_LLM_CHECKER_UNAVAILABLE,
        "pause_for_review",
        "medium",
        "Tier 2 semantic checker failed, timed out, or returned an invalid verdict",
    ),
    RULE_ML_INJECTION_SUSPECT: RuleSpec(
        RULE_ML_INJECTION_SUSPECT,
        "pause_for_review",
        "high",
        "ML text gate scored the text as injection-like phrasing that the deterministic rules missed",
    ),
    RULE_ML_GATE_UNAVAILABLE: RuleSpec(
        RULE_ML_GATE_UNAVAILABLE,
        "pause_for_review",
        "medium",
        "ML text gate weights are unreadable or scoring failed",
    ),
    RULE_LETHAL_TRIFECTA: RuleSpec(
        RULE_LETHAL_TRIFECTA,
        "block",
        "critical",
        "Outbound sink in a session already tainted by private data and untrusted input (lethal trifecta)",
    ),
    "RULE_INTERNAL_ERROR": RuleSpec(
        "RULE_INTERNAL_ERROR", "pause_for_review", "high", "Deterministic firewall raised an internal error"
    ),
}

_FALLBACK_SEVERITY: Severity = "medium"


def finding(rule_id: str, source: str, message: str) -> ThreatFinding:
    """Build a finding with the severity registered for ``rule_id``."""

    spec = RULES.get(rule_id)
    severity: Severity = spec.severity if spec is not None else _FALLBACK_SEVERITY
    return ThreatFinding(rule_id=rule_id, severity=severity, source=source, message=message)


def decide(findings: Iterable[ThreatFinding]) -> Decision:
    """Collapse findings into a decision: block wins, otherwise pause, else allow."""

    paused = False
    for item in findings:
        paused = True
        spec = RULES.get(item.rule_id)
        if spec is not None and spec.action == "block":
            return "block"
    if paused:
        return "pause_for_review"
    return "allow"
