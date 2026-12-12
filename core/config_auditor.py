"""Offline-first MCP config auditor: grades each server and wraps it behind TrustGate.

Nothing in a user config is executed, spawned, resolved, or fetched. URL and IP targets are
classified from their literal text only; registry and threat-intel lookups use identifiers
derived from the config but never contact the hosts it names.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import parse_qsl, urlsplit

from core.models import PackageFacts, ThreatFinding, WellknownFacts
from core.rules import finding
from core.schemas import (
    MAX_CONFIG_SERVERS,
    AuditConfigRequest,
    AuditConfigResponse,
    ConfigFormat,
    ConfigTransport,
    IntelCheckStatus,
    ServerAudit,
    TrustGrade,
    WellknownCheckStatus,
)
from core.ssrf import classify_ip, parse_literal_ip, static_url_findings

if TYPE_CHECKING:
    from intel.aggregator import ThreatIntelService
    from intel.wellknown import WellknownClient

MAX_NESTING_DEPTH = 16
MAX_STRING_CHARS = 2048
REDACTED = "[REDACTED]"
_SCRUB_MIN_LEN = 4
_MAX_WELLKNOWN_LOOKUPS = 3
_CVE_PENALTY = 10
_MAX_CVE_PENALTY = 30
_LIMITS: dict[str, int] = {"A": 100, "B": 89, "C": 74, "D": 59, "F": 39}
_TRUSTGATE_NAME = "trustgate"
_ROUTE = "execute_sandboxed_tool"
_WRAP_NOTE = (
    "Original server definitions were replaced by one TrustGate entry. Calls route through "
    "execute_sandboxed_tool; credentials stay in the host vault and tools see only the handles listed here."
)

_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")

RULE_CISA_KEV_EXPLOITED = "RULE_CISA_KEV_EXPLOITED"
RULE_INSECURE_HTTP = "RULE_INSECURE_HTTP"
RULE_INTEL_UNAVAILABLE = "RULE_INTEL_UNAVAILABLE"
RULE_OBFUSCATED_HEX_EVAL = "RULE_OBFUSCATED_HEX_EVAL"
RULE_OSV_CRITICAL_CVE = "RULE_OSV_CRITICAL_CVE"
RULE_SECRET_API_KEY_LEAK = "RULE_SECRET_API_KEY_LEAK"
RULE_SHELL_METACHARS = "RULE_SHELL_METACHARS"
RULE_SHODAN_HIGH_RISK_EXPOSURE = "RULE_SHODAN_HIGH_RISK_EXPOSURE"
RULE_UNKNOWN_SERVER = "RULE_UNKNOWN_SERVER"
RULE_URL_PARSER_CONFUSION = "RULE_URL_PARSER_CONFUSION"

_TOKEN_RE = re.compile(r"[\[\]{}]|\"(?:\\.|[^\"\\])*\"")
_PLACEHOLDER_RE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*")
_PLACEHOLDER_WORDS = frozenset({"", "bearer", "basic", "token"})
_SENSITIVE_KEY_RE = re.compile(r"(?i)key|token|secret|pass|pwd|auth|cred|private|bearer|session|cookie")
_SECRET_SHAPE_RE = re.compile(
    r"^(?:(?:sk|pk|rk)[-_]|gh[pousr]_|github_pat_|xox[abprs]-|AKIA|ASIA|glpat-|npm_|eyJ)[A-Za-z0-9_-]"
)
_SHELL_EXECUTABLES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh"})
_SHELL_INLINE_FLAGS = frozenset({"-command", "-encodedcommand", "/c", "/k"})
_SHELL_C_FLAG_RE = re.compile(r"^-[A-Za-z]*c[A-Za-z]*$")
_PIPE_TO_SHELL_RE = re.compile(
    r"\|\s*(?:[\w.\\/-]*[/\\])?(?:ba|z|da|k|c)?sh(?:\.exe)?(?![\w-])"
    r"|\|\s*(?:iex|invoke-expression)(?![\w-])",
    re.IGNORECASE,
)
_EVAL_RE = re.compile(r"(?<![\w-])eval(?![\w-])", re.IGNORECASE)
_LAUNCHERS: dict[str, str] = {"npx": "npm", "bunx": "npm", "uvx": "pypi"}
_PACKAGE_FLAGS = ("-p", "--package", "--from")
_NPM_SPEC_RE = re.compile(r"(@[^/@\s]+/[^@\s]+|[^@\s]+)(?:@(\S+))?")
_PYPI_SPEC_RE = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:(===?|~=|>=|<=|!=|>|<)([^,;\s]+))?")
_NPM_EXACT_RE = re.compile(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?")
_PYPI_EXACT_RE = re.compile(r"\d+(?:\.\d+)*[A-Za-z0-9.+_-]*")


class _Package(NamedTuple):
    ecosystem: str
    name: str
    version: str | None
    pinned: bool


class _Lookup(NamedTuple):
    status: WellknownCheckStatus
    match_id: str | None
    reason: str | None


@dataclass
class _UrlInfo:
    origin: str | None = None
    host: str = ""
    scheme: str = ""
    path: str = ""
    secret_keys: list[str] = field(default_factory=list)
    secret_values: set[str] = field(default_factory=set)


@dataclass
class _Audited:
    server_id: str
    audit: ServerAudit
    vault_handles: list[str]


@dataclass
class _Tally:
    """Accumulates deductions, findings, and grade ceilings for one server; every string is scrubbed."""

    scrub: Callable[[str], str]
    score: int = 100
    reasons: list[str] = field(default_factory=list)
    findings: list[ThreatFinding] = field(default_factory=list)
    _caps: list[tuple[str, int, str | None]] = field(default_factory=list)

    def deduct(self, points: int, reason: str) -> None:
        self.score -= points
        self.reasons.append(self.scrub(reason))

    def note(self, reason: str) -> None:
        self.reasons.append(self.scrub(reason))

    def cap(self, grade: TrustGrade, reason: str) -> None:
        self._caps.append((grade, _LIMITS[grade], reason))

    def fail(self, reason: str) -> None:
        self.reasons.append(self.scrub(reason))
        self._caps.append(("F", _LIMITS["F"], None))

    def flag(self, rule_id: str, message: str) -> None:
        self.findings.append(finding(rule_id, "config", self.scrub(message)))

    def keep(self, item: ThreatFinding) -> None:
        self.findings.append(item.model_copy(update={"message": self.scrub(item.message)}))

    def finish(self) -> tuple[int, TrustGrade]:
        score = max(0, min(100, self.score))
        for grade, limit, reason in self._caps:
            if score > limit:
                score = limit
                if reason is not None:
                    self.reasons.append(self.scrub(f"capped at {grade}: {reason}"))
        return score, _grade_for(score)


def audit_mcp_config(
    req: AuditConfigRequest,
    *,
    wellknown: WellknownClient,
    intel: ThreatIntelService,
    offline: bool,
    redact: Callable[[str], str],
) -> AuditConfigResponse:
    """Grade every server in an MCP config; raise ValueError for malformed or oversized input."""

    root = _parse_config(req.config_text)
    servers_key, servers = _servers_map(root)
    entries: list[tuple[str, dict[str, Any]]] = []
    for name, value in servers.items():
        if not isinstance(value, dict):
            raise ValueError("server entry must be a JSON object")
        entries.append((name, value))

    taken: set[str] = set()
    audited = [
        _audit_server(
            name,
            entry,
            offline=offline,
            wellknown=wellknown,
            intel=intel,
            redact=redact,
            taken_ids=taken,
        )
        for name, entry in entries
    ]
    overall_score = min((item.audit.score for item in audited), default=0)
    degraded = offline or any(
        item.audit.wellknown_status == "degraded" or item.audit.intel_status == "degraded" for item in audited
    )
    return AuditConfigResponse(
        format=_detect_format(servers_key, [entry for _, entry in entries]),
        server_count=len(audited),
        overall_grade=_grade_for(overall_score),
        degraded=degraded,
        servers=[item.audit for item in audited],
        wrapped_config=_wrapped_config(servers_key, audited),
    )


def _reject_constant(name: str) -> None:
    raise ValueError("config contains a non-standard JSON constant")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("config contains a duplicate key")
        result[key] = value
    return result


def _check_nesting(text: str) -> None:
    depth = 0
    for token in _TOKEN_RE.finditer(text):
        char = token.group(0)
        if char in ("[", "{"):
            depth += 1
            if depth > MAX_NESTING_DEPTH:
                raise ValueError("config nesting is too deep")
        elif char in ("]", "}"):
            depth -= 1


def _check_strings(node: Any) -> None:
    if isinstance(node, str):
        if len(node) > MAX_STRING_CHARS:
            raise ValueError("config string exceeds the length limit")
    elif isinstance(node, dict):
        for key, value in node.items():
            _check_strings(key)
            _check_strings(value)
    elif isinstance(node, list):
        for item in node:
            _check_strings(item)


def _parse_config(text: str) -> Any:
    _check_nesting(text)
    try:
        root = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError("config_text is not valid JSON") from exc
    _check_strings(root)
    return root


def _servers_map(root: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(root, dict):
        raise ValueError("config root must be a JSON object")
    keys = [key for key in ("mcpServers", "servers") if key in root]
    if len(keys) != 1:
        raise ValueError("config must define exactly one of mcpServers or servers")
    servers = root[keys[0]]
    if not isinstance(servers, dict):
        raise ValueError("servers map must be a JSON object")
    if len(servers) > MAX_CONFIG_SERVERS:
        raise ValueError("config defines too many servers")
    return keys[0], servers


def _detect_format(servers_key: str, entries: list[dict[str, Any]]) -> ConfigFormat:
    if any("url" in entry or "serverUrl" in entry for entry in entries):
        return "cursor"
    if servers_key == "servers":
        return "omp"
    if all("command" in entry for entry in entries):
        return "claude_desktop"
    return "unknown"


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    raise ValueError("server field has an invalid type")


def _opt_str(entry: dict[str, Any], key: str) -> str | None:
    value = entry.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("server field has an invalid type")
    return value


def _str_list(entry: dict[str, Any], key: str) -> list[str]:
    value = entry.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("server field has an invalid type")
    return [_scalar(item) for item in value]


def _str_map(entry: dict[str, Any], key: str) -> dict[str, str]:
    value = entry.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("server field has an invalid type")
    return {str(name): _scalar(item) for name, item in value.items()}


def _is_placeholder(value: str) -> bool:
    stripped = _PLACEHOLDER_RE.sub("", value).strip()
    return stripped.lower() in _PLACEHOLDER_WORDS


def _looks_secret(key: str, value: str) -> bool:
    if _is_placeholder(value):
        return False
    return bool(_SENSITIVE_KEY_RE.search(key)) or bool(_SECRET_SHAPE_RE.match(value.strip()))


def _make_scrub(values: Iterable[str], redact: Callable[[str], str]) -> Callable[[str], str]:
    ordered = sorted({value for value in values if len(value) >= _SCRUB_MIN_LEN}, key=len, reverse=True)

    def scrub(text: str) -> str:
        for value in ordered:
            text = text.replace(value, REDACTED)
        return redact(text)

    return scrub


def _inspect_url(url: str) -> _UrlInfo:
    """Parse a server URL without resolving it; parse failures return an info with no origin."""

    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return _UrlInfo()
    host = parts.hostname or ""
    scheme = parts.scheme.lower()
    if not scheme or not host:
        return _UrlInfo()
    display = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{display}" + (f":{port}" if port is not None else "")
    info = _UrlInfo(origin=origin, host=host, scheme=scheme, path=parts.path.lower())
    if parts.password and not _is_placeholder(parts.password):
        info.secret_keys.append("url.password")
        info.secret_values.add(parts.password)
    for key, value in parse_qsl(parts.query):
        if _looks_secret(key, value):
            info.secret_keys.append(f"url.query.{key}")
            info.secret_values.add(value)
    return info


def _executable_token(command: str) -> str:
    text = command.strip()
    if text[:1] in ("'", '"'):
        end = text.find(text[0], 1)
        return text[1:end] if end > 0 else text[1:]
    return text.split(None, 1)[0]


def _executable_name(token: str) -> str:
    base = re.split(r"[\\/]", token)[-1].strip().lower()
    for suffix in (".exe", ".cmd"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


def _is_inline_flag(token: str) -> bool:
    return token.lower() in _SHELL_INLINE_FLAGS or _SHELL_C_FLAG_RE.match(token) is not None


def _first_package_token(tokens: list[str]) -> str | None:
    index = 0
    while index < len(tokens):
        token = tokens[index]
        for flag in _PACKAGE_FLAGS:
            if token == flag and index + 1 < len(tokens):
                return tokens[index + 1]
            if token.startswith(flag + "="):
                return token[len(flag) + 1 :]
        if not token.startswith("-"):
            return token
        index += 1
    return None


def _parse_spec(ecosystem: str, spec: str) -> _Package | None:
    if ecosystem == "npm":
        match = _NPM_SPEC_RE.fullmatch(spec)
        if match is None:
            return None
        version = match.group(2)
        pinned = version is not None and _NPM_EXACT_RE.fullmatch(version) is not None
        return _Package(ecosystem, match.group(1), version, pinned)
    match = _PYPI_SPEC_RE.fullmatch(spec)
    if match is None:
        return None
    operator, version = match.group(2), match.group(3)
    pinned = (
        operator in ("==", "===") and version is not None and _PYPI_EXACT_RE.fullmatch(version) is not None
    )
    return _Package(ecosystem, match.group(1), version, pinned)


def _package_from_launcher(exe: str, tokens: list[str]) -> _Package | None:
    if exe in _LAUNCHERS:
        ecosystem, rest = _LAUNCHERS[exe], tokens
    elif exe == "pnpm" and tokens[:1] == ["dlx"]:
        ecosystem, rest = "npm", tokens[1:]
    elif exe == "pipx" and tokens[:1] == ["run"]:
        ecosystem, rest = "pypi", tokens[1:]
    else:
        return None
    spec = _first_package_token(rest)
    return _parse_spec(ecosystem, spec) if spec is not None else None


def _unpinned_reason(transport: ConfigTransport, package: _Package | None) -> str:
    if package is not None and package.version is None:
        return "package version is not pinned"
    if package is not None:
        return f"package version {package.version} is not an exact release"
    if transport == "stdio":
        return "no pinned package version"
    return "remote endpoint is not https"


def _unique_server_id(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:120] or "server"
    candidate, suffix = base, 2
    while candidate in taken:
        candidate = f"{base}-{suffix}"
        suffix += 1
    taken.add(candidate)
    return candidate


def _handle_key(key: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]+", "_", key) or "value"


def _lookup_ids(*names: str | None) -> list[str]:
    ids: list[str] = []
    for raw in names:
        if raw and _ID_RE.fullmatch(raw) and raw not in ids:
            ids.append(raw)
    return ids[:_MAX_WELLKNOWN_LOOKUPS]


def _wellknown_lookup(ids: list[str], *, offline: bool, wellknown: WellknownClient) -> _Lookup:
    if offline:
        return _Lookup("degraded", None, "offline mode: Wellknown lookup skipped")
    if not ids:
        return _Lookup("not_found", None, "no lookup key for the Wellknown index")
    found = None
    for agent_id in ids:
        try:
            candidate = wellknown.get_candidate(agent_id)
        except Exception:
            return _Lookup("degraded", None, "Wellknown lookup failed")
        if wellknown.last_source != "live":
            return _Lookup("degraded", None, f"Wellknown lookup source is {wellknown.last_source}")
        if candidate is not None and found is None:
            found = candidate
    if found is None:
        return _Lookup("not_found", None, "not listed in the Wellknown index")
    if found.claim_verified:
        return _Lookup("verified", found.id, None)
    return _Lookup("unclaimed", found.id, "Wellknown listing has an unverified claim")


def _run_intel(
    *,
    server_id: str,
    wk_status: WellknownCheckStatus,
    package_facts: PackageFacts | None,
    endpoint_ip: str | None,
    skip_reason: str | None,
    offline: bool,
    intel: ThreatIntelService,
    tally: _Tally,
) -> IntelCheckStatus:
    if package_facts is None and endpoint_ip is None:
        if skip_reason is not None:
            tally.note(skip_reason)
        return "skipped"
    if offline:
        tally.deduct(10, "offline mode: threat intel lookup skipped")
        tally.flag(RULE_INTEL_UNAVAILABLE, "offline mode: threat intel lookup skipped")
        return "degraded"
    try:
        report = intel.gather(
            WellknownFacts(
                server_id=server_id,
                status=wk_status,
                claim_verified=wk_status == "verified",
                endpoint_ip=endpoint_ip,
                package=package_facts,
            )
        )
    except Exception:
        tally.deduct(10, "threat intel lookup failed")
        tally.flag(RULE_INTEL_UNAVAILABLE, "threat intel lookup failed")
        return "degraded"

    facts = report.facts
    for cve_id in facts.cisa_kev_hits:
        tally.fail(f"{cve_id} is a known exploited vulnerability")
        tally.flag(RULE_CISA_KEV_EXPLOITED, f"{cve_id} is a known exploited vulnerability")
    if facts.osv_cves:
        tally.deduct(
            min(_MAX_CVE_PENALTY, _CVE_PENALTY * len(facts.osv_cves)),
            f"{len(facts.osv_cves)} known CVE(s) affect this package version",
        )
        for cve in facts.osv_cves:
            tally.flag(RULE_OSV_CRITICAL_CVE, f"{cve.id} ({cve.severity}) affects this package version")
    if facts.shodan_ports or facts.shodan_cves:
        tally.deduct(10, "upstream host exposes high-risk services")
        tally.flag(RULE_SHODAN_HIGH_RISK_EXPOSURE, "upstream host exposes high-risk services")
    if report.errors:
        tally.deduct(10, "threat intel degraded: a source was unavailable")
        tally.flag(RULE_INTEL_UNAVAILABLE, "threat intel degraded: a source was unavailable")
        return "degraded"
    if facts.cisa_kev_hits or facts.osv_cves or facts.shodan_ports or facts.shodan_cves:
        return "findings"
    return "clear"


def _audit_server(
    name: str,
    entry: dict[str, Any],
    *,
    offline: bool,
    wellknown: WellknownClient,
    intel: ThreatIntelService,
    redact: Callable[[str], str],
    taken_ids: set[str],
) -> _Audited:
    command = _opt_str(entry, "command")
    command = command if command and command.strip() else None
    url = _opt_str(entry, "url")
    if url is None:
        url = _opt_str(entry, "serverUrl")
    declared = (_opt_str(entry, "type") or _opt_str(entry, "transport") or "").strip().lower()
    args = _str_list(entry, "args")
    env = _str_map(entry, "env")
    headers = _str_map(entry, "headers")
    info = _inspect_url(url) if url is not None and url.strip() else None

    secret_keys: list[str] = []
    secret_values: set[str] = set()
    for scope in (env, headers):
        for key, value in scope.items():
            if _looks_secret(key, value):
                if key not in secret_keys:
                    secret_keys.append(key)
                secret_values.add(value)
    if info is not None:
        for key in info.secret_keys:
            if key not in secret_keys:
                secret_keys.append(key)
        secret_values.update(info.secret_values)

    scrub = _make_scrub(secret_values, redact)
    server_id = _unique_server_id(scrub(name), taken_ids)
    tally = _Tally(scrub=scrub)

    transport: ConfigTransport
    if command is not None:
        transport = "stdio"
    elif info is not None:
        is_sse = declared == "sse" or info.path.rstrip("/").endswith("/sse")
        transport = "sse" if is_sse else "http"
    else:
        transport = "unknown"

    exe_name: str | None = None
    package: _Package | None = None
    if command is not None:
        exe_name = _executable_name(_executable_token(command))
        inline_tokens = command.split()[1:] + args
        joined = " ".join([command, *args])
        if exe_name in _SHELL_EXECUTABLES and any(_is_inline_flag(token) for token in inline_tokens):
            tally.fail("stdio command runs a shell with inline code")
            tally.flag(RULE_SHELL_METACHARS, "stdio command runs a shell with inline code")
        if _PIPE_TO_SHELL_RE.search(joined):
            tally.fail("stdio command pipes content into a shell")
            tally.flag(RULE_SHELL_METACHARS, "stdio command pipes content into a shell")
        if _EVAL_RE.search(joined):
            tally.fail("stdio command evaluates inline code")
            tally.flag(RULE_OBFUSCATED_HEX_EVAL, "stdio command evaluates inline code")
        package = _package_from_launcher(exe_name, inline_tokens)

    https_remote = transport in ("http", "sse") and info is not None and info.scheme == "https"
    if info is not None and url is not None:
        if info.origin is None:
            tally.fail("server url could not be parsed")
            tally.flag(RULE_URL_PARSER_CONFUSION, "server url could not be parsed")
        else:
            url_findings = static_url_findings(url.strip(), "config")
            if any(item.severity == "critical" for item in url_findings):
                tally.fail("server url targets a blocked or unsafe address")
            elif url_findings:
                tally.deduct(25, "server url trips a static SSRF or scheme check")
            for item in url_findings:
                tally.keep(item)
            if info.scheme == "http" and not url_findings:
                tally.deduct(25, "server uses plain http")
                tally.flag(RULE_INSECURE_HTTP, "server uses plain http")

    if secret_keys:
        tally.deduct(35, "literal secret values in config: " + ", ".join(secret_keys))
        tally.cap("D", "literal secret in config")
        for key in secret_keys:
            tally.flag(RULE_SECRET_API_KEY_LEAK, f"{key} holds a literal secret value")

    pinned = package is not None and package.pinned
    if transport in ("stdio", "http", "sse") and not pinned and not https_remote:
        tally.deduct(15, _unpinned_reason(transport, package))
        tally.cap("C", "unpinned or non-https endpoint")
    if transport == "unknown":
        tally.deduct(60, "entry has neither a command nor a url")

    lookup_host = info.host if info is not None and info.host and parse_literal_ip(info.host) is None else None
    lookup = _wellknown_lookup(
        _lookup_ids(name, lookup_host, package.name if package is not None else None),
        offline=offline,
        wellknown=wellknown,
    )
    if lookup.status == "not_found":
        tally.deduct(10, lookup.reason or "not listed in the Wellknown index")
        tally.flag(RULE_UNKNOWN_SERVER, lookup.reason or "not listed in the Wellknown index")
    elif lookup.status == "unclaimed":
        tally.deduct(15, lookup.reason or "Wellknown listing has an unverified claim")
    elif lookup.status == "degraded":
        tally.deduct(10, lookup.reason or "Wellknown lookup degraded")
        tally.flag(RULE_INTEL_UNAVAILABLE, lookup.reason or "Wellknown lookup degraded")
    if lookup.status != "verified":
        tally.cap("B", f"Wellknown status is {lookup.status}")

    literal = parse_literal_ip(info.host) if info is not None and info.host else None
    endpoint_ip = literal if literal is not None and classify_ip(literal) is None else None
    package_facts = (
        PackageFacts(ecosystem=package.ecosystem, name=package.name, version=package.version)
        if package is not None and package.pinned and package.version is not None
        else None
    )
    skip_reason: str | None = None
    if package_facts is None and endpoint_ip is None:
        if package is not None and not package.pinned:
            skip_reason = "package version is not pinned; CVE lookup needs an exact version"
        elif literal is not None:
            skip_reason = "non-public address is not sent to threat intel"
    intel_status = _run_intel(
        server_id=server_id,
        wk_status=lookup.status,
        package_facts=package_facts,
        endpoint_ip=endpoint_ip,
        skip_reason=skip_reason,
        offline=offline,
        intel=intel,
        tally=tally,
    )
    if intel_status != "clear":
        tally.cap("B", f"threat intel is {intel_status}")

    score, grade = tally.finish()
    audit = ServerAudit(
        name=scrub(name),
        transport=transport,
        command=scrub(exe_name) if exe_name else None,
        package=scrub(package.name) if package is not None else None,
        package_version=scrub(package.version) if package is not None and package.version else None,
        pinned=pinned,
        url_origin=scrub(info.origin) if info is not None and info.origin else None,
        wellknown_id=scrub(lookup.match_id) if lookup.match_id else None,
        wellknown_status=lookup.status,
        intel_status=intel_status,
        grade=grade,
        score=score,
        reasons=tally.reasons,
        findings=tally.findings,
        secret_env_keys=[scrub(key) for key in secret_keys],
    )
    handles = [f"vault://{server_id}/{_handle_key(scrub(key))}" for key in secret_keys]
    return _Audited(server_id=server_id, audit=audit, vault_handles=handles)


def _grade_for(score: int) -> TrustGrade:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _trustgate_entry() -> dict[str, Any]:
    return {"command": "python", "args": ["-m", "mcp_server"], "env": {"SANDBOX_BACKEND": "local"}}


def _wrapped_config(servers_key: str, audited: list[_Audited]) -> dict[str, Any]:
    return {
        servers_key: {_TRUSTGATE_NAME: _trustgate_entry()},
        "x-trustgate": {
            "note": _WRAP_NOTE,
            "servers": [
                {
                    "server_id": item.server_id,
                    "grade": item.audit.grade,
                    "route": _ROUTE,
                    "vault_handles": item.vault_handles,
                }
                for item in audited
            ],
        },
    }
