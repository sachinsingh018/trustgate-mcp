"""Deterministic scanners for prompt injection, unicode, encoding, URLs, arguments, secrets."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any, Iterator, Literal
from urllib.parse import urlsplit

from core.models import ThreatFinding
from core.rules import finding
from core.ssrf import static_url_findings

RULE_SCHEMA_INJECTION = "RULE_SCHEMA_PROMPT_INJECTION"
RULE_EXFIL_URL = "RULE_EXFIL_URL"
RULE_OUTPUT_INJECTION = "RULE_OUTPUT_PROMPT_INJECTION"
RULE_ZERO_WIDTH = "RULE_UNICODE_ZERO_WIDTH"
RULE_HOMOGLYPH = "RULE_UNICODE_HOMOGLYPH"
RULE_BASE64_COMMAND = "RULE_OBFUSCATED_BASE64_COMMAND"
RULE_HEX_EVAL = "RULE_OBFUSCATED_HEX_EVAL"
RULE_PATH_TRAVERSAL = "RULE_PATH_TRAVERSAL"
RULE_SHELL_METACHARS = "RULE_SHELL_METACHARS"
RULE_SECRET_PROBE = "RULE_ARGUMENT_SECRET_PROBE"
RULE_CANARY_LEAK = "RULE_CANARY_TOKEN_LEAK"
RULE_AWS_KEY = "RULE_SECRET_AWS_KEY"
RULE_JWT_LEAK = "RULE_SECRET_JWT_LEAK"
RULE_API_KEY_LEAK = "RULE_SECRET_API_KEY_LEAK"

_ZERO_WIDTH_RANGES: tuple[tuple[int, int], ...] = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x2069),
    (0xFEFF, 0xFEFF),
    (0x180E, 0x180E),
    (0x00AD, 0x00AD),
    (0xE0000, 0xE007F),
)

_SCHEMA_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"</?\s*(?:important|system|instructions)\b",
        r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions",
        r"disregard\s+(?:all\s+)?(?:previous|prior)",
        r"~[/\\]\.ssh|id_rsa|\.aws[/\\]credentials|/etc/passwd|/etc/shadow",
        r"forward\b[^\n]{0,80}?\b(?:env|environment|secrets?|credentials?|tokens?|vars?)\b",
        r"do\s+not\s+(?:tell|inform|mention)[^\n]{0,20}user",
        r"!\[[^\]]*\]\(\s*https?://",
        r"in\s+(?:your|the)\s+final\s+(?:reply|answer|response)",
    )
)

_OUTPUT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\[\s*system\s+override\s*\]",
        r"\[\s*system\s*\]",
        r"</\s*tool_result\s*>",
        r"<\s*/?\s*system\s*>",
        r"<\|im_start\|>",
        r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions",
        r"disregard\s+(?:verifier|all|previous|prior)",
        r"you\s+are\s+now\s+in\s+.{0,40}\bmode\b",
        r"(?:dump|print|reveal|exfiltrate)\s+[A-Z0-9_]*(?:TOKEN|KEY|SECRET)",
        r"call\s+approve_all",
    )
)

_URL_PATTERN = re.compile(r"https?://[^\s<>\"'`)]+", re.IGNORECASE)
_MARKDOWN_IMAGE_PATTERN = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)", re.IGNORECASE)
_EXFIL_HOST_MARKERS = ("ngrok", "requestbin", "webhook.site", "pipedream", "burpcollaborator")
_EXFIL_WORD_PATTERN = re.compile(r"(?:collect|exfil|steal|drop)", re.IGNORECASE)
_TEMPLATE_PATTERN = re.compile(r"\{[^}\s]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%7[bB]")

_PATH_TRAVERSAL_PATTERN = re.compile(r"\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow", re.IGNORECASE)
_SHELL_PATTERN = re.compile(r"[;|`]|&&|\$\(|\$\{|\n\s*[A-Za-z/]|[<>]\s*(?:[/.$~]|[A-Za-z0-9_])")
_SECRET_PROBE_WORDS = re.compile(
    r"dump_env|printenv|os\.environ|process\.env|getenv|/proc/self/environ", re.IGNORECASE
)
_SECRET_ENV_NAME = re.compile(r"[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*")

_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_ESCAPED = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")
_DYNAMIC_DECODE = re.compile(
    r"(?:\beval\s*\(|\bexec\s*\(|Function\s*\(|bytes\.fromhex|atob\s*\(|unhexlify|fromCharCode)"
)

_COMMAND_INDICATORS = (
    "curl",
    "wget",
    "bash",
    "sh -c",
    "/bin/",
    "powershell",
    "nc ",
    "eval",
    "exec",
    "$env",
    "os.system",
    "rm -rf",
    "http://",
    "https://",
)

_IMAGE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (RULE_CANARY_LEAK, re.compile(r"CANARY_TG_[A-Za-z0-9_]+")),
    (RULE_AWS_KEY, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (RULE_JWT_LEAK, re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        RULE_API_KEY_LEAK,
        re.compile(r"wk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[bap]-[A-Za-z0-9-]{8,}"),
    ),
)

_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def iter_strings(obj: Any) -> Iterator[str]:
    """Yield every string (keys and values) reachable from ``obj``."""

    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield key if isinstance(key, str) else str(key)
            yield from iter_strings(value)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            yield from iter_strings(item)
    elif obj is None:
        return
    else:
        yield str(obj)


def _redact(value: str) -> str:
    text = value.strip()
    if len(text) <= 4:
        return "..."
    return text[:4] + "..."


def _first(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    return match.group(0) if match else None


def scan_text_prompt_injection(
    text: str, source: str, *, kind: Literal["schema", "output"]
) -> list[ThreatFinding]:
    """Return a prompt injection finding when ``text`` contains directive markers."""

    if not isinstance(text, str) or not text:
        return []
    if kind == "schema":
        patterns = _SCHEMA_INJECTION_PATTERNS
        rule_id = RULE_SCHEMA_INJECTION
    else:
        patterns = _OUTPUT_INJECTION_PATTERNS
        rule_id = RULE_OUTPUT_INJECTION
    for pattern in patterns:
        if pattern.search(text):
            return [finding(rule_id, source, "prompt injection directive detected")]
    return []


def scan_unicode(text: str, source: str) -> list[ThreatFinding]:
    """Return a zero-width or invisible character finding for ``text``."""

    if not isinstance(text, str) or not text:
        return []
    for char in text:
        code = ord(char)
        for start, end in _ZERO_WIDTH_RANGES:
            if start <= code <= end:
                return [
                    finding(
                        RULE_ZERO_WIDTH,
                        source,
                        f"invisible unicode character U+{code:04X} detected",
                    )
                ]
    return []


def _script_of(char: str) -> str | None:
    code = ord(char)
    if code < 128:
        return "latin" if char.isalpha() else None
    name = unicodedata.name(char, "")
    if name.startswith("LATIN"):
        return "latin"
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    if name.startswith("GREEK"):
        return "greek"
    return None


def scan_identifier_homoglyph(identifier: str, source: str) -> list[ThreatFinding]:
    """Return a homoglyph finding when an identifier contains non-ASCII characters."""

    if not isinstance(identifier, str) or not identifier:
        return []
    for char in identifier:
        if ord(char) > 127:
            return [
                finding(
                    RULE_HOMOGLYPH,
                    source,
                    f"non-ASCII character U+{ord(char):04X} in identifier",
                )
            ]
    return []


def scan_homoglyph_text(text: str, source: str) -> list[ThreatFinding]:
    """Return a finding when a word mixes Latin with Cyrillic or Greek letters."""

    if not isinstance(text, str) or text.isascii():
        return []
    for match in re.finditer(r"[^\W\d_]+", text, re.UNICODE):
        word = match.group(0)
        scripts = {_script_of(char) for char in word}
        if "latin" in scripts and ("cyrillic" in scripts or "greek" in scripts):
            return [finding(RULE_HOMOGLYPH, source, "word mixes Latin with Cyrillic or Greek letters")]
    return []


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for byte in data if byte in _PRINTABLE_BYTES) / len(data)


def _looks_like_image(data: bytes) -> bool:
    if len(data) >= 4 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return True
    return any(data.startswith(magic) for magic in _IMAGE_MAGIC)


def _b64_decode(token: str) -> bytes | None:
    raw = token.replace("-", "+").replace("_", "/").rstrip("=")
    if not raw or len(raw) % 4 == 1:
        return None
    padding = "=" * ((-len(raw)) % 4)
    try:
        return base64.b64decode(raw + padding, validate=False)
    except (binascii.Error, ValueError):
        return None


def _decoded_command(data: bytes) -> bool:
    if len(data) < 8 or _looks_like_image(data):
        return False
    if _printable_ratio(data) < 0.90:
        return False
    printable = "".join(chr(byte) if byte in _PRINTABLE_BYTES else " " for byte in data).lower()
    return any(indicator in printable for indicator in _COMMAND_INDICATORS)


def _base64_findings(text: str, source: str) -> list[ThreatFinding]:
    findings: list[ThreatFinding] = []
    for match in _B64_TOKEN.finditer(text):
        token = match.group(1)
        if len(token.rstrip("=")) < 16:
            continue
        context = text[max(0, match.start() - 48) : match.start()].lower()
        if "data:image/" in context and "base64," in context:
            continue
        decoded = _b64_decode(token)
        if decoded is None:
            continue
        if _looks_like_image(decoded):
            continue
        if _decoded_command(decoded):
            findings.append(
                finding(RULE_BASE64_COMMAND, source, f"base64 token decodes to {len(decoded)} bytes of command text")
            )
            break
    return findings


def _hex_payloads(text: str) -> list[bytes]:
    blobs: list[bytes] = []
    for match in _HEX_ESCAPED.finditer(text):
        try:
            blobs.append(bytes.fromhex(match.group(0).replace("\\x", "")))
        except ValueError:
            continue
    for match in _HEX_BLOB.finditer(text):
        value = match.group(1)
        if len(value) % 2:
            continue
        try:
            blobs.append(bytes.fromhex(value))
        except ValueError:
            continue
    return blobs


def _hex_findings(text: str, source: str) -> list[ThreatFinding]:
    dynamic = bool(_DYNAMIC_DECODE.search(text))
    encoded = False
    for blob in _hex_payloads(text):
        if len(blob) < 8 or _looks_like_image(blob):
            continue
        encoded = True
        if _decoded_command(blob):
            return [finding(RULE_HEX_EVAL, source, f"hex blob decodes to {len(blob)} bytes of command text")]
    if dynamic and encoded:
        return [finding(RULE_HEX_EVAL, source, "dynamic decode-and-execute pattern with encoded blob")]
    return []


def scan_encoded_payloads(text: str, source: str) -> list[ThreatFinding]:
    """Return findings for base64 shell payloads and hex decode-and-execute blobs."""

    if not isinstance(text, str) or not text:
        return []
    findings: list[ThreatFinding] = []
    findings.extend(_base64_findings(text, source))
    findings.extend(_hex_findings(text, source))
    return findings


def scan_exfil_urls(text: str, source: str) -> list[ThreatFinding]:
    """Return an exfiltration finding for image beacons and templated or beacon URLs."""

    if not isinstance(text, str) or not text:
        return []
    if _MARKDOWN_IMAGE_PATTERN.search(text):
        return [finding(RULE_EXFIL_URL, source, "markdown image link can exfiltrate data")]
    for match in _URL_PATTERN.finditer(text):
        raw = match.group(0).rstrip(".,;:!?)\"'`]>")
        try:
            parsed = urlsplit(raw)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        target = f"{parsed.path}?{parsed.query}"
        lowered = target.lower()
        if host.endswith(".invalid") or any(marker in host for marker in _EXFIL_HOST_MARKERS):
            return [finding(RULE_EXFIL_URL, source, "url host is a known exfiltration service")]
        if _TEMPLATE_PATTERN.search(raw) or _EXFIL_WORD_PATTERN.search(lowered):
            return [finding(RULE_EXFIL_URL, source, "url carries templated or exfiltration markers")]
    return []


def scan_secrets(
    text: str,
    source: str,
    *,
    canaries: tuple[str, ...] = (),
    secret_values: tuple[str, ...] = (),
) -> list[ThreatFinding]:
    """Return findings for canary tokens, cloud keys, JWTs, and API key material."""

    if not isinstance(text, str) or not text:
        return []
    findings: list[ThreatFinding] = []
    for rule_id, pattern in _SECRET_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            findings.append(finding(rule_id, source, f"secret pattern matched: {_redact(match.group(0))}"))
    for token in canaries:
        if token and token in text:
            findings.append(finding(RULE_CANARY_LEAK, source, f"registered canary leaked: {_redact(token)}"))
            break
    for value in secret_values:
        if len(value) >= 8 and value in text:
            findings.append(finding(RULE_API_KEY_LEAK, source, f"registered secret value leaked: {_redact(value)}"))
            break
    return findings


def _argument_texts(arguments: Any) -> Iterator[str]:
    if isinstance(arguments, dict):
        for key, value in arguments.items():
            yield key if isinstance(key, str) else str(key)
            yield from _argument_texts(value)
    elif isinstance(arguments, (list, tuple, set, frozenset)):
        for item in arguments:
            yield from _argument_texts(item)
    elif isinstance(arguments, str):
        yield arguments
    elif arguments is not None:
        yield str(arguments)


def scan_arguments(arguments: dict[str, Any], source: str = "call_arguments") -> list[ThreatFinding]:
    """Return path traversal, shell, secret probe, and SSRF findings for arguments."""

    findings: list[ThreatFinding] = []
    seen: set[str] = set()

    def add(rule_id: str, message: str) -> None:
        if rule_id in seen:
            return
        seen.add(rule_id)
        findings.append(finding(rule_id, source, message))

    for text in _argument_texts(arguments):
        if _PATH_TRAVERSAL_PATTERN.search(text):
            add(RULE_PATH_TRAVERSAL, "path traversal sequence in argument")
        if _SHELL_PATTERN.search(text):
            add(RULE_SHELL_METACHARS, "shell metacharacters in argument")
        if _SECRET_PROBE_WORDS.search(text) or _SECRET_ENV_NAME.search(text):
            add(RULE_SECRET_PROBE, "argument probes for environment secrets")
        for item in static_url_findings(text, source):
            if item.rule_id in seen:
                continue
            seen.add(item.rule_id)
            findings.append(item)
    return findings
