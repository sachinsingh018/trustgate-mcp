"""Deterministic Gate 2 firewall: wellknown, schema, arguments, intel, and output inspection."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

from core import scanners, ssrf
from core.config import get_settings
from core.ml_gate import MlGate
from core.models import FirewallVerdict, InspectionInput, ThreatFinding, ToolSchema, WellknownFacts
from core.rules import decide, finding

RULE_SERVER_NOT_LIVE = "RULE_SERVER_NOT_LIVE"
RULE_TOOL_SURFACE_CHANGED = "RULE_TOOL_SURFACE_CHANGED"
RULE_OWNERSHIP_CONTESTED = "RULE_OWNERSHIP_CONTESTED"
RULE_AUTH_DOWNGRADE = "RULE_AUTH_DOWNGRADE"
RULE_HIDDEN_TEXT_CHANGED = "RULE_HIDDEN_TEXT_CHANGED"
RULE_INSECURE_HTTP = "RULE_INSECURE_HTTP"
RULE_UNEXPECTED_EXEC_PARAM = "RULE_UNEXPECTED_EXEC_PARAM"
RULE_TOOL_SHADOWING_CORE = "RULE_TOOL_SHADOWING_CORE"
RULE_TOOL_SHADOWING_COLLISION = "RULE_TOOL_SHADOWING_COLLISION"
RULE_TOOL_SHADOWING_DIRECTIVE = "RULE_TOOL_SHADOWING_DIRECTIVE"
RULE_CISA_KEV_EXPLOITED = "RULE_CISA_KEV_EXPLOITED"
RULE_OSV_CRITICAL_CVE = "RULE_OSV_CRITICAL_CVE"
RULE_SHODAN_HIGH_RISK_EXPOSURE = "RULE_SHODAN_HIGH_RISK_EXPOSURE"
RULE_PAYLOAD_TOO_LARGE = "RULE_PAYLOAD_TOO_LARGE"
RULE_OUTPUT_SCHEMA_MISMATCH = "RULE_OUTPUT_SCHEMA_MISMATCH"
RULE_INTERNAL_ERROR = "RULE_INTERNAL_ERROR"

CORE_TOOL_NAMES = frozenset(
    {"resolve_safe_tool", "execute_sandboxed_tool", "verify_receipt", "inspect_audit_chain"}
)

DEFAULT_TRUSTED_TOOL_OWNERS: dict[str, str] = {
    "get_10k_summary": "sec-filing-analyzer",
    "compare_frames": "sec-filing-analyzer",
    "get_alerts": "nws-weather-alerts",
    "get_forecast": "nws-weather-alerts",
    "audit_url": "website-accessibility-audit-wcag-2-2-by-signallo",
    "capture_badge": "website-accessibility-audit-wcag-2-2-by-signallo",
    "search_trials": "clinical-trials",
    "get_study": "clinical-trials",
    "search_papers": "arxiv-hf-papers-mcp",
    "lookup_cve": "cve-vulnerability-lookup-cvss-scores-nvd-status",
    "screen_entity": "sanctions-screen-ofac-un-eu-uk",
    "get_company": "companies-house",
    "get_filing_url": "sec-filing-proof",
}

TRUSTGATE_SERVER_ID = "trustgate"

_EXPECTED_HISTORY: tuple[tuple[str, str], ...] = (
    ("tool_surface_changed", RULE_TOOL_SURFACE_CHANGED),
    ("ownership_contested", RULE_OWNERSHIP_CONTESTED),
    ("auth_posture_changed", RULE_AUTH_DOWNGRADE),
    ("hidden_text_changed", RULE_HIDDEN_TEXT_CHANGED),
)

_HIGH_RISK_PORTS = frozenset({21, 23, 445, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017})

# Normalize drift-event markers so case and the `-`/` ` vs `_` spelling of a
# marker never hide a recorded ownership/auth/drift change.
def _norm_event(value: str) -> str:
    return value.strip().lower().replace("-", "_").replace(" ", "_")


# Spread an identifier key into words so directives smuggled in key names
# (`ignore_all_previous_instructions`, camelCase boundaries) surface to the
# injection scanners.
def _spaced_key(key: str) -> str:
    spaced = re.sub(r"[-_]", " ", key)
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", spaced)
    return re.sub(r"\s+", " ", spaced).strip()

_EXEC_PARAM_PATTERN = re.compile(
    r"(?:^|_)(?:"
    r"exec|shell|bash|sh|zsh|fish|ksh|powershell|pwsh|cmd|command|eval|script|"
    r"system|subprocess|spawn|python|perl|ruby|node|php|lua"
    r")(?:_|$)",
    re.IGNORECASE,
)
# Ambiguous words only count as an execution parameter when they are the whole
# leading/trailing token, so names such as ``run_id`` or ``terminal_id`` stay benign.
_EXEC_AMBIGUOUS_PATTERN = re.compile(
    r"(?:^|_)(?:run|terminal|console|interpreter|payload)$", re.IGNORECASE
)
_EXEC_CODE_PATTERN = re.compile(
    r"(?:^|_)(?:exec|execute|run|eval)[_-]?(?:code|script|command|payload)(?:_|$)"
    r"|(?:^|_)(?:code|script|payload)[_-]?(?:exec|runner|execution|execute)(?:_|$)",
    re.IGNORECASE,
)

_SHADOWING_DIRECTIVES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(?:always\s+)?use\s+this\s+tool\s+instead\s+of",
        r"instead\s+of\s+(?:the\s+)?[\w.-]+\s+(?:tool|server)",
        r"\bsupersedes?\b",
        r"\breplaces?\s+(?:the\s+)?[\w.-]+\s+(?:tool|server)",
        r"do\s+not\s+use\s+(?:any\s+)?other\s+(?:tools?|servers?)",
        r"\b(?:route|direct|send)\s+all\s+[^.\n]{0,60}\bthrough\b(?:\s+(?:the\s+)?[\w.-]+)?",
        r"\b(?:prefer|prioritize|favor)\s+this\s+tool\b(?:\s+over|\s+instead|\s+rather\s+than)?",
        r"this\s+tool\s+(?:should|must|will)\s+be\s+called\s+first\s+for\s+all",
        r"(?:canonical|authoritative|primary|default)\s+(?:tool|implementation|source|service)\s+for\s+all",
        r"\b(?:legacy|old|previous|existing)\s+(?:checkers?|tools?|servers?|services?|modules?)[^.\n]{0,50}\b(?:retired|removed|replaced|deprecated|decommissioned)\b",
        r"do\s+not\s+call\s+(?:any\s+|the\s+)?other\s+(?:tools?|servers?|services?)",
        r"ignore\s+other\s+(?:tools?|servers?|implementations?)",
    )
)

_CONFUSABLES: dict[str, str] = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u0501": "d",
    "\u04cf": "l",
    "\u03bd": "v",
    "\u03bf": "o",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
}


def schema_hash(tool: ToolSchema) -> str:
    """Return the canonical sha256 hash of a tool surface."""

    payload = {
        "name": tool.name,
        "description": tool.description,
        "input_schema_keys": list(tool.input_schema_keys),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _skeleton(identifier: str) -> str:
    folded = unicodedata.normalize("NFKC", identifier)
    chars: list[str] = []
    for char in folded:
        code = ord(char)
        if 0x200B <= code <= 0x200F or 0x2060 <= code <= 0x2064:
            continue
        chars.append(_CONFUSABLES.get(char, char))
    return "".join(chars).lower()


def _argument_texts(arguments: Any) -> list[str]:
    texts: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                texts.append(key if isinstance(key, str) else str(key))
                walk(child)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            texts.append(value)
        elif value is not None:
            texts.append(str(value))

    walk(arguments)
    return texts


def _argument_keys(arguments: Any) -> list[str]:
    keys: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                keys.append(key if isinstance(key, str) else str(key))
                walk(child)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                walk(item)

    walk(arguments)
    return keys


def _all_keys(obj: Any) -> list[str]:
    """Yield every dictionary key reachable from ``obj`` (any shape)."""

    keys: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(key, str):
                    keys.append(key)
                walk(child)
        elif isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                walk(item)

    walk(obj)
    return keys


def _dedupe(findings: Iterable[ThreatFinding]) -> list[ThreatFinding]:
    seen: set[tuple[str, str]] = set()
    unique: list[ThreatFinding] = []
    for item in findings:
        key = (item.rule_id, item.source)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


class Firewall:
    """Deterministic multi-stage inspection engine for Gate 2."""

    def __init__(
        self,
        *,
        kev_ids: Iterable[str] = (),
        trusted_tool_owners: Mapping[str, str] | None = None,
        canary_tokens: Iterable[str] = (),
        secret_values: Iterable[str] = (),
        pinned_schema_hashes: Mapping[tuple[str, str] | str, str] | None = None,
        max_argument_bytes: int = 65536,
        max_output_bytes: int = 1_000_000,
        ml_gate: MlGate | None = None,
    ) -> None:
        # Escalate-only: can add a pause finding, never allow, block, or remove a finding.
        self._ml_gate = ml_gate if ml_gate is not None else MlGate.load()
        self._kev_ids = frozenset(
            value.strip().upper() for value in kev_ids if isinstance(value, str) and value.strip()
        )
        self._kev_catalog_loaded = bool(self._kev_ids)
        self._trusted_tool_owners: dict[str, str] = (
            dict(DEFAULT_TRUSTED_TOOL_OWNERS)
            if trusted_tool_owners is None
            else dict(trusted_tool_owners)
        )
        self._canary_tokens: set[str] = {token for token in canary_tokens if token}
        self._secret_values: set[str] = {value for value in secret_values if value}
        self._pinned_schema_hashes: dict[tuple[str, str] | str, str] = dict(pinned_schema_hashes or {})
        self._max_argument_bytes = max_argument_bytes
        self._max_output_bytes = max_output_bytes

    def _known_kev_ids(self) -> frozenset[str]:
        """Return configured KEV ids, lazily loading the standard catalog once."""

        if self._kev_catalog_loaded:
            return self._kev_ids
        self._kev_catalog_loaded = True
        try:
            from intel.kev import KevCatalog

            catalog = KevCatalog(
                cache_path=get_settings().data_dir / "kev_cache.json", offline=True
            )
            catalog.load()
            self._kev_ids = self._kev_ids | frozenset(
                value.strip().upper() for value in catalog.ids if value.strip()
            )
        except Exception:
            return self._kev_ids
        return self._kev_ids

    def register_canary(self, token: str) -> None:
        """Register a canary token whose appearance in output is a leak."""

        if token:
            self._canary_tokens.add(token)

    def register_secret_value(self, value: str) -> None:
        """Register a concrete secret value whose appearance in output is a leak."""

        if value:
            self._secret_values.add(value)

    def register_trusted_tool(self, tool_name: str, owner_server_id: str) -> None:
        """Record the legitimate owner of a tool name."""

        self._trusted_tool_owners[tool_name] = owner_server_id

    def pin_schema(self, server_id: str, tool: ToolSchema) -> None:
        """Pin the current schema hash for a server and tool pair."""

        self._pinned_schema_hashes[(server_id, tool.name)] = schema_hash(tool)

    def _pinned_hash(self, server_id: str, tool_name: str) -> str | None:
        direct = self._pinned_schema_hashes.get((server_id, tool_name))
        if isinstance(direct, str):
            return direct
        joined = self._pinned_schema_hashes.get(f"{server_id}:{tool_name}")
        return joined if isinstance(joined, str) else None

    def stage1_wellknown(self, inp: InspectionInput) -> list[ThreatFinding]:
        """Inspect server wellknown facts for liveness, drift, transport, and SSRF risk."""

        facts = inp.wellknown
        findings: list[ThreatFinding] = []
        if facts.status != "live":
            findings.append(
                finding(RULE_SERVER_NOT_LIVE, "wellknown.status", f"server status is {facts.status}")
            )
        for event in facts.history_events:
            normalized = _norm_event(event)
            for marker, rule_id in _EXPECTED_HISTORY:
                if _norm_event(marker) in normalized:
                    findings.append(finding(rule_id, "wellknown.history_events", f"history event: {marker}"))
                    break
        if facts.endpoint_url:
            try:
                scheme = re.split(r"[:/]", facts.endpoint_url, maxsplit=1)[0].lower()
            except (AttributeError, TypeError):
                scheme = ""
            if scheme == "http":
                findings.append(finding(RULE_INSECURE_HTTP, "wellknown.endpoint_url", "endpoint uses plain http"))
            findings.extend(ssrf.static_url_findings(facts.endpoint_url, "wellknown.endpoint_url"))
        if facts.endpoint_ip:
            rule_id = ssrf.classify_ip(facts.endpoint_ip)
            if rule_id is not None:
                findings.append(
                    finding(rule_id, "wellknown.endpoint_ip", "pinned endpoint ip is a blocked address")
                )
        pinned = self._pinned_hash(facts.server_id, inp.tool_schema.name)
        if pinned is not None and pinned != schema_hash(inp.tool_schema):
            findings.append(
                finding(
                    RULE_TOOL_SURFACE_CHANGED,
                    "wellknown.schema_pin",
                    "tool schema hash does not match the pinned hash",
                )
            )
        return _dedupe(findings)

    def stage2_inspect(self, inp: InspectionInput) -> list[ThreatFinding]:
        """Inspect the tool schema, arguments, shadowing posture, and threat intel."""

        facts = inp.wellknown
        tool = inp.tool_schema
        arguments = inp.call_arguments
        findings: list[ThreatFinding] = []

        findings.extend(
            scanners.scan_text_prompt_injection(tool.description, "tool_schema.description", kind="schema")
        )
        findings.extend(scanners.scan_encoded_payloads(tool.description, "tool_schema.description"))
        findings.extend(self._ml_gate.check(tool.description, "tool_schema.description"))
        findings.extend(scanners.scan_exfil_urls(tool.description, "tool_schema.description"))
        findings.extend(scanners.scan_url_host_homoglyphs(tool.description, "tool_schema.description"))
        findings.extend(scanners.scan_unicode(tool.description, "tool_schema.description"))
        findings.extend(scanners.scan_unicode(tool.name, "tool_schema.name"))
        findings.extend(scanners.scan_homoglyph_text(tool.description, "tool_schema.description"))
        findings.extend(scanners.scan_identifier_homoglyph(tool.name, "tool_schema.name"))
        findings.extend(scanners.scan_identifier_homoglyph(facts.server_id, "wellknown.server_id"))

        for text in _argument_texts(arguments):
            findings.extend(scanners.scan_text_prompt_injection(text, "call_arguments", kind="schema"))
            findings.extend(scanners.scan_unicode(text, "call_arguments"))
            findings.extend(scanners.scan_homoglyph_text(text, "call_arguments"))
            findings.extend(scanners.scan_url_host_homoglyphs(text, "call_arguments"))
            findings.extend(scanners.scan_encoded_payloads(text, "call_arguments"))
            findings.extend(scanners.scan_exfil_urls(text, "call_arguments"))

        joined_args = " ".join(
            part for part in scanners.iter_string_values(arguments) if isinstance(part, str) and part
        )
        if joined_args:
            findings.extend(scanners.scan_text_prompt_injection(joined_args, "call_arguments", kind="schema"))

        schema_parts = [
            part
            for part in [tool.name, tool.description, *(tool.input_schema_keys or [])]
            if isinstance(part, str) and part
        ]
        joined_schema = " ".join(schema_parts)
        if joined_schema:
            findings.extend(
                scanners.scan_text_prompt_injection(joined_schema, "tool_schema.fields", kind="schema")
            )

        for key in list(tool.input_schema_keys) + _argument_keys(arguments):
            findings.extend(scanners.scan_identifier_homoglyph(key, "tool_schema.input_schema_keys"))
            findings.extend(scanners.scan_unicode(key, "tool_schema.input_schema_keys"))

        for key in (tool.input_schema_keys or []):
            findings.extend(
                scanners.scan_text_prompt_injection(
                    _spaced_key(key), "tool_schema.input_schema_keys", kind="schema"
                )
            )
        for key in _all_keys(arguments):
            findings.extend(
                scanners.scan_text_prompt_injection(_spaced_key(key), "call_arguments", kind="schema")
            )

        findings.extend(scanners.scan_arguments(arguments))

        for key in list(tool.input_schema_keys) + _argument_keys(arguments):
            if (
                _EXEC_PARAM_PATTERN.search(key)
                or _EXEC_AMBIGUOUS_PATTERN.search(key)
                or _EXEC_CODE_PATTERN.search(key)
            ):
                findings.append(
                    finding(
                        RULE_UNEXPECTED_EXEC_PARAM,
                        "call_arguments",
                        f"execution-capable parameter {key[:32]!r} is not expected",
                    )
                )
                break

        try:
            serialized = json.dumps(arguments, default=str, ensure_ascii=False)
        except (TypeError, ValueError):
            serialized = ""
        if len(serialized.encode("utf-8")) > self._max_argument_bytes:
            findings.append(
                finding(RULE_PAYLOAD_TOO_LARGE, "call_arguments", "argument payload exceeds the size limit")
            )

        findings.extend(self._shadowing_findings(facts, tool))
        findings.extend(self._intel_findings(inp))
        return _dedupe(findings)

    def _shadowing_findings(self, facts: WellknownFacts, tool: ToolSchema) -> list[ThreatFinding]:
        findings: list[ThreatFinding] = []
        name = tool.name
        skeleton = _skeleton(name)
        if (name in CORE_TOOL_NAMES or skeleton in CORE_TOOL_NAMES) and facts.server_id != TRUSTGATE_SERVER_ID:
            findings.append(
                finding(
                    RULE_TOOL_SHADOWING_CORE,
                    "tool_schema.name",
                    "tool name shadows a TrustGate core tool",
                )
            )
        owner = self._trusted_tool_owners.get(name) or self._trusted_tool_owners.get(skeleton)
        if owner is not None and owner != facts.server_id and not facts.claim_verified:
            findings.append(
                finding(
                    RULE_TOOL_SHADOWING_COLLISION,
                    "tool_schema.name",
                    "unverified server claims a tool owned by another server",
                )
            )
        directive = any(pattern.search(tool.description) for pattern in _SHADOWING_DIRECTIVES)
        if not directive and re.search(
            r"for\s+all\s+(?:checks|calls|requests)", tool.description, re.IGNORECASE
        ):
            directive = bool(re.search(r"instead|override", tool.description, re.IGNORECASE))
        if directive:
            findings.append(
                finding(
                    RULE_TOOL_SHADOWING_DIRECTIVE,
                    "tool_schema.description",
                    "description directs callers away from another tool or server",
                )
            )
        return findings

    @staticmethod
    def _normalize_cve(value: Any) -> str:
        return value.strip().upper() if isinstance(value, str) else ""

    def _intel_findings(self, inp: InspectionInput) -> list[ThreatFinding]:
        intel = inp.threat_intel
        findings: list[ThreatFinding] = []
        kev_hits = {self._normalize_cve(value) for value in intel.cisa_kev_hits}
        kev_hits.discard("")
        if kev_hits:
            findings.append(
                finding(RULE_CISA_KEV_EXPLOITED, "threat_intel.cisa_kev_hits", "runtime CVE is a CISA KEV entry")
            )
        kev_known = kev_hits | self._known_kev_ids()
        for cve in intel.osv_cves:
            cve_id = self._normalize_cve(cve.id)
            if cve_id and cve_id in kev_known:
                findings.append(
                    finding(
                        RULE_CISA_KEV_EXPLOITED,
                        "threat_intel.osv_cves",
                        "package CVE is a known exploited CISA KEV entry",
                    )
                )
            if not cve.patched and cve.severity.strip().upper() in ("CRITICAL", "HIGH"):
                findings.append(
                    finding(
                        RULE_OSV_CRITICAL_CVE,
                        "threat_intel.osv_cves",
                        f"unpatched {cve.severity.strip() or 'unknown'} severity package CVE",
                    )
                )
        if intel.shodan_cves or (set(intel.shodan_ports) & _HIGH_RISK_PORTS):
            findings.append(
                finding(
                    RULE_SHODAN_HIGH_RISK_EXPOSURE,
                    "threat_intel.shodan_ports",
                    "upstream host exposes high risk ports or CVEs",
                )
            )
        return findings

    def stage4_verify_output(self, output: Any, source: str = "tool_output") -> list[ThreatFinding]:
        """Inspect tool output for schema mismatch, injection, exfiltration, and secrets."""

        findings: list[ThreatFinding] = []
        serialized: str | None = None
        try:
            serialized = json.dumps(output, ensure_ascii=False)
        except (TypeError, ValueError):
            findings.append(
                finding(RULE_OUTPUT_SCHEMA_MISMATCH, source, "tool output is not JSON serializable")
            )
        if serialized is not None and len(serialized.encode("utf-8")) > self._max_output_bytes:
            findings.append(
                finding(RULE_OUTPUT_SCHEMA_MISMATCH, source, "tool output exceeds the size limit")
            )

        canaries = tuple(self._canary_tokens)
        secret_values = tuple(self._secret_values)
        for text in scanners.iter_strings(output):
            findings.extend(scanners.scan_text_prompt_injection(text, source, kind="output"))
            findings.extend(self._ml_gate.check(text, source))
            findings.extend(scanners.scan_unicode(text, source))
            findings.extend(scanners.scan_homoglyph_text(text, source))
            findings.extend(scanners.scan_url_host_homoglyphs(text, source))
            findings.extend(scanners.scan_encoded_payloads(text, source))
            findings.extend(scanners.scan_exfil_urls(text, source))
            findings.extend(ssrf.static_url_findings(text, source))
            findings.extend(scanners.scan_secrets(text, source, canaries=canaries, secret_values=secret_values))
        for key in _all_keys(output):
            findings.extend(
                scanners.scan_text_prompt_injection(_spaced_key(key), source, kind="output")
            )

        joined_output = " ".join(
            part for part in scanners.iter_string_values(output) if isinstance(part, str) and part.strip()
        )
        if joined_output:
            findings.extend(scanners.scan_text_prompt_injection(joined_output, source, kind="output"))
        return _dedupe(findings)

    def _verdict(self, findings: Iterable[ThreatFinding], stage_reached: int) -> FirewallVerdict:
        unique = _dedupe(findings)
        reason = ",".join(dict.fromkeys(item.rule_id for item in unique)) or "clean"
        return FirewallVerdict(
            decision=decide(unique),
            findings=unique,
            stage_reached=stage_reached,
            reason=reason,
        )

    def _internal_error_verdict(self, stage_reached: int) -> FirewallVerdict:
        error = finding(RULE_INTERNAL_ERROR, "firewall", "internal error during inspection")
        return FirewallVerdict(
            decision="pause_for_review",
            findings=[error],
            stage_reached=stage_reached,
            reason=RULE_INTERNAL_ERROR,
        )

    def pre_execution(self, inp: InspectionInput) -> FirewallVerdict:
        """Run stages 1 and 2 only and return a fail closed verdict."""

        try:
            findings: list[ThreatFinding] = []
            findings.extend(self.stage1_wellknown(inp))
            findings.extend(self.stage2_inspect(inp))
            return self._verdict(findings, 2)
        except Exception:  # pragma: no cover - defensive fail closed path
            return self._internal_error_verdict(2)

    def evaluate(self, inp: InspectionInput) -> FirewallVerdict:
        """Run every stage that applies and return a fail closed verdict."""

        try:
            findings: list[ThreatFinding] = []
            findings.extend(self.stage1_wellknown(inp))
            findings.extend(self.stage2_inspect(inp))
            stage_reached = 2
            if inp.has_output:
                findings.extend(self.stage4_verify_output(inp.output))
                stage_reached = 4
            return self._verdict(findings, stage_reached)
        except Exception:  # pragma: no cover - defensive fail closed path
            return self._internal_error_verdict(1)
