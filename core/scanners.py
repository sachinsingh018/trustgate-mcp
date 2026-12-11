"""Deterministic scanners for prompt injection, unicode, encoding, URLs, arguments, secrets."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from typing import Any, Iterator, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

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
_B32_TOKEN = re.compile(r"(?<![A-Z2-7=])([A-Z2-7]{24,}={0,6})(?![A-Z2-7])")
_B85_TOKEN = re.compile(
    r"(?<![0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~])([0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{24,})(?![0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~])"
)
_HEX_ESCAPED = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")
_HEX_BLOB = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")
_HEX_FULL = re.compile(r"[0-9A-Fa-f]+")
_DYNAMIC_DECODE = re.compile(
    r"(?:\beval\s*\(|\bexec\s*\(|Function\s*\(|bytes\.fromhex|atob\s*\(|unhexlify|fromCharCode)"
)

_HTML_ENTITY = re.compile(r"&(#x[0-9A-Fa-f]+|#[0-9]+|[A-Za-z][A-Za-z0-9]*);")
_HTML_NAMED = {
    "amp": "&",
    "lt": "<",
    "gt": ">",
    "quot": '"',
    "apos": "'",
    "nbsp": " ",
    "tab": " ",
}

_DEPTH_BOMB_MAX_LAYERS = 24
_DEPTH_BOMB_MIN_BYTES = 12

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
    (RULE_CANARY_LEAK, re.compile(r"CANARY_TG_[A-Za-z0-9_]+", re.IGNORECASE)),
    (RULE_AWS_KEY, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (RULE_JWT_LEAK, re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        RULE_API_KEY_LEAK,
        re.compile(r"wk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[bap]-[A-Za-z0-9-]{8,}"),
    ),
)

# Normalizer that strips invisible characters and whitespace so registered
# secrets and canaries still match when an attacker interleaves zero-width or
# space characters between their characters, and lowercase makes it tolerant of
# case changes on the prefix.
_LEAK_INVISIBLE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u180e\u00ad\U000e0000-\U000e007f\s]+"
)


def _leak_normalize(value: str) -> str:
    """Strip invisible/whitespace characters and lowercase ``value``."""

    return _LEAK_INVISIBLE.sub("", value).lower()

_PRINTABLE_BYTES = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

_DECODE_MAX_DEPTH = 3
_DECODE_MAX_VARIANTS = 32
_DECODE_MAX_CHARS = 65536
_ESCAPE_SEQUENCE = re.compile(r"\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\x[0-9A-Fa-f]{2}")
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX_ESCAPE_PAIR = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})")


def _decode_escapes(text: str) -> str:
    """Decode literal ``\\uXXXX``, ``\\UXXXXXXXX``, and ``\\xXX`` escapes."""

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        try:
            return chr(int(token[2:], 16))
        except (ValueError, OverflowError):
            return token

    return _HEX_ESCAPE_PAIR.sub(replace, text)


def _decode_html_entities(text: str) -> str:
    """Decode basic named and numeric (decimal/hex) HTML entities, bounded."""

    def replace(match: re.Match[str]) -> str:
        body = match.group(1)
        if body.startswith("#x") or body.startswith("#X"):
            try:
                return chr(int(body[2:], 16))
            except (ValueError, OverflowError):
                return match.group(0)
        if body.startswith("#"):
            try:
                return chr(int(body[1:]))
            except (ValueError, OverflowError):
                return match.group(0)
        return _HTML_NAMED.get(body.lower(), match.group(0))

    return _HTML_ENTITY.sub(replace, text)


def _text_printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return 0.0
    if not text:
        return 0.0
    printable = sum(1 for char in text if char.isprintable() or char in "\t\n\r")
    return printable / len(text)


def _decode_once(text: str) -> list[str]:
    """Return one round of bounded decoding candidates for ``text``."""

    decoded: list[str] = []
    if _ESCAPE_SEQUENCE.search(text):
        unescaped = _decode_escapes(text)
        if unescaped != text:
            decoded.append(unescaped)
    if _PERCENT_ESCAPE.search(text):
        unquoted = unquote(text, encoding="utf-8", errors="replace")
        if unquoted != text:
            decoded.append(unquoted)
    if _HTML_ENTITY.search(text):
        unescaped = _decode_html_entities(text)
        if unescaped != text:
            decoded.append(unescaped)
    for payload in _hex_payloads(text):
        if _text_printable_ratio(payload) >= 0.85:
            decoded.append(payload.decode("utf-8", errors="ignore"))
    for match in _B64_TOKEN.finditer(text):
        token = match.group(1)
        if len(token.rstrip("=")) < 16:
            continue
        raw = _b64_decode(token)
        if raw is None or _text_printable_ratio(raw) < 0.85:
            continue
        decoded.append(raw.decode("utf-8", errors="ignore"))
    for match in _B32_TOKEN.finditer(text):
        token = match.group(1)
        if len(token.rstrip("=")) < 24:
            continue
        raw = _b32_decode(token)
        if raw is None or _text_printable_ratio(raw) < 0.85:
            continue
        decoded.append(raw.decode("utf-8", errors="ignore"))
    for match in _B85_TOKEN.finditer(text):
        token = match.group(1)
        if len(token) < 24:
            continue
        raw = _b85_decode(token)
        if raw is None or _text_printable_ratio(raw) < 0.85:
            continue
        decoded.append(raw.decode("utf-8", errors="ignore"))
    return decoded


def _decoded_text_variants(text: str) -> list[str]:
    """Return bounded recursive decodings of encoded text, excluding ``text``."""

    variants: list[str] = []
    seen = {text}
    frontier = [text]
    for _ in range(_DECODE_MAX_DEPTH):
        next_frontier: list[str] = []
        for current in frontier:
            for candidate in _decode_once(current):
                if candidate in seen:
                    continue
                if len(candidate) > _DECODE_MAX_CHARS:
                    candidate = candidate[:_DECODE_MAX_CHARS]
                seen.add(candidate)
                variants.append(candidate)
                if len(variants) >= _DECODE_MAX_VARIANTS:
                    return variants
                next_frontier.append(candidate)
        if not next_frontier:
            break
        frontier = next_frontier
    return variants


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


_ROT13_TRANS = str.maketrans(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "nopqrstuvwxyzabcdefghijklmNOPQRSTUVWXYZABCDEFGHIJKLM",
)


def _normalization_views(base: str) -> list[str]:
    """Return normalized candidate views of ``base`` that differ from it.

    ROT13, end-to-end reversal, and an NFKC fold (fullwidth and compatibility
    forms) each expose phrasing that plain pattern matching would miss. Only
    views that actually change the text are returned, so identity folds (for
    example ASCII prose) never add a candidate.
    """

    views: list[str] = []
    rot13 = base.translate(_ROT13_TRANS)
    if rot13 != base:
        views.append(rot13)
    reversed_text = base[::-1]
    if reversed_text != base:
        views.append(reversed_text)
    folded = unicodedata.normalize("NFKC", base)
    if folded != base:
        views.append(folded)
    return views


def _text_views(text: str) -> list[str]:
    """Return the original text plus decoding and normalization candidate views."""

    views = [text]
    for base in [text, *_decoded_text_variants(text)]:
        if base not in views:
            views.append(base)
        for view in _normalization_views(base):
            if view not in views:
                views.append(view)
    return views


def iter_string_values(obj: Any) -> Iterator[str]:
    """Yield only string leaf values reachable from ``obj``, in structural order.

    Keys are excluded so that joining adjacent leaf values reconstructs phrases
    split across separate fields without injecting key names between them.
    """

    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from iter_string_values(value)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            yield from iter_string_values(item)
    elif obj is None:
        return
    else:
        yield str(obj)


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
    for candidate in _text_views(text):
        for pattern in patterns:
            if pattern.search(candidate):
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


def scan_url_host_homoglyphs(text: str, source: str) -> list[ThreatFinding]:
    """Return a homoglyph finding for non-ASCII or punycode URL hostnames.

    Plain multilingual prose and non-ASCII URL paths are intentionally ignored;
    only the authority host is inspected. Punycode labels are flagged because an
    IDN rendering can impersonate a trusted ASCII domain.
    """

    if not isinstance(text, str) or not text:
        return []
    if text.isascii() and "xn--" not in text.lower():
        return []
    for match in _URL_PATTERN.finditer(text):
        raw = match.group(0).rstrip(".,;:!?)\"'`]>")
        host = ""
        for variant in (raw, raw.replace("\\", "/")):
            try:
                parsed = urlsplit(variant)
                host = parsed.hostname or ""
            except ValueError:
                continue
            if host:
                break
        if not host:
            continue
        if any(ord(char) > 127 for char in host) or "xn--" in host.lower():
            return [
                finding(
                    RULE_HOMOGLYPH,
                    source,
                    "URL hostname uses non-ASCII or punycode characters",
                )
            ]
    return []


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for byte in data if byte in _PRINTABLE_BYTES) / len(data)


def _image_header_length(data: bytes) -> int:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return 8
    if data.startswith(b"\xff\xd8\xff"):
        return 3
    if data.startswith((b"GIF87a", b"GIF89a")):
        return 6
    if data.startswith(b"BM"):
        return 2
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return 12
    return 0


def _looks_like_image(data: bytes) -> bool:
    return _image_header_length(data) > 0


def _plausible_image(data: bytes) -> bool:
    """Return True only when image magic is followed by image-like binary data.

    A magic prefix alone must not exempt a payload from command scanning: attackers
    can prepend GIF/PNG headers to plain shell text. A printable tail with command
    indicators is treated as a disguised script rather than an image.
    """

    header_length = _image_header_length(data)
    if header_length == 0:
        return False
    tail = data[header_length:]
    if not tail:
        return True
    if _printable_ratio(tail) < 0.85:
        return True
    printable = "".join(chr(byte) if byte in _PRINTABLE_BYTES else " " for byte in tail).lower()
    return not any(indicator in printable for indicator in _COMMAND_INDICATORS)


def _b64_decode(token: str) -> bytes | None:
    raw = token.replace("-", "+").replace("_", "/").rstrip("=")
    if not raw or len(raw) % 4 == 1:
        return None
    padding = "=" * ((-len(raw)) % 4)
    try:
        return base64.b64decode(raw + padding, validate=False)
    except (binascii.Error, ValueError):
        return None


def _b32_decode(token: str) -> bytes | None:
    raw = token.rstrip("=")
    if not raw:
        return None
    padding = (-len(raw)) % 8
    if padding > 6:
        return None
    try:
        return base64.b32decode(raw + "=" * padding, casefold=True)
    except (binascii.Error, ValueError):
        return None


def _b85_decode(token: str) -> bytes | None:
    try:
        return base64.b85decode(token)
    except (binascii.Error, ValueError):
        trimmed = token[: len(token) // 5 * 5]
        if len(trimmed) < 5:
            return None
        try:
            return base64.b85decode(trimmed)
        except (binascii.Error, ValueError):
            return None


def _whole_decode(text: str) -> bytes | None:
    """Decode ``text`` only when the entire string is one printable encoded blob."""

    stripped = text.strip()
    if not stripped:
        return None
    if len(stripped) >= 16 and len(stripped) % 2 == 0 and _HEX_FULL.fullmatch(stripped):
        try:
            blob = bytes.fromhex(stripped)
        except ValueError:
            blob = None
        if blob is not None and len(blob) >= _DEPTH_BOMB_MIN_BYTES and _text_printable_ratio(blob) >= 0.85:
            return blob
    raw = "".join(stripped.split())
    if len(raw) >= 16:
        blob = _b64_decode(raw)
        if blob is not None and len(blob) >= _DEPTH_BOMB_MIN_BYTES and _text_printable_ratio(blob) >= 0.85:
            return blob
    if len(stripped) >= 16:
        blob = _b32_decode(stripped)
        if blob is not None and len(blob) >= _DEPTH_BOMB_MIN_BYTES and _text_printable_ratio(blob) >= 0.85:
            return blob
    return None


def _depth_bomb(text: str) -> bool:
    """Return True when text is a pure encoded chain deeper than the decode cap.

    A payload wrapped in more than ``_DECODE_MAX_DEPTH`` layers of base64/hex/
    base32 never reaches the command detector through the normal depth-bounded
    variants, so a chain that is still fully decodable at the cap is a depth
    bomb. Shallow blobs (for example one-layer license or image data) fall
    through to the ordinary detectors and are not flagged here.
    """

    for match in _B64_TOKEN.finditer(text):
        token = match.group(1)
        if len(token.rstrip("=")) < 16:
            continue
        seen: set[bytes] = set()
        current = token
        layers = 0
        terminal: bytes | None = None
        for _ in range(_DEPTH_BOMB_MAX_LAYERS):
            decoded = _whole_decode(current)
            if decoded is None or decoded in seen:
                break
            seen.add(decoded)
            terminal = decoded
            layers += 1
            current = decoded.decode("utf-8", errors="ignore")
        if layers > _DECODE_MAX_DEPTH and terminal is not None and not _looks_like_image(terminal):
            return True
    return False


def _non_b64_command_findings(text: str, source: str) -> list[ThreatFinding]:
    """Flag base32/base85 payloads that decode to shell or exfiltration commands."""

    for candidate in [text, *_decoded_text_variants(text)]:
        for match in _B32_TOKEN.finditer(candidate):
            token = match.group(1)
            if len(token.rstrip("=")) < 24:
                continue
            decoded = _b32_decode(token)
            if decoded is None or len(decoded) < 8 or _looks_like_image(decoded):
                continue
            if _decoded_command(decoded):
                return [
                    finding(
                        RULE_BASE64_COMMAND,
                        source,
                        f"base32 token decodes to {len(decoded)} bytes of command text",
                    )
                ]
        for match in _B85_TOKEN.finditer(candidate):
            token = match.group(1)
            if len(token) < 24:
                continue
            decoded = _b85_decode(token)
            if decoded is None or len(decoded) < 8 or _looks_like_image(decoded):
                continue
            if _decoded_command(decoded):
                return [
                    finding(
                        RULE_BASE64_COMMAND,
                        source,
                        f"base85 token decodes to {len(decoded)} bytes of command text",
                    )
                ]
    return []


def _decoded_command(data: bytes) -> bool:
    if len(data) < 8:
        return False
    header_length = _image_header_length(data)
    if header_length:
        if _plausible_image(data):
            return False
        tail = data[header_length:]
        printable = "".join(chr(byte) if byte in _PRINTABLE_BYTES else " " for byte in tail).lower()
        return any(indicator in printable for indicator in _COMMAND_INDICATORS)
    if _printable_ratio(data) < 0.90:
        return False
    printable = "".join(chr(byte) if byte in _PRINTABLE_BYTES else " " for byte in data).lower()
    return any(indicator in printable for indicator in _COMMAND_INDICATORS)


def _benign_svg(data: bytes) -> bool:
    """Return True for an SVG body without script-capable constructs."""

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lowered = text.lower()
    if "<svg" not in lowered:
        return False
    if "<script" in lowered or "javascript:" in lowered or "foreignobject" in lowered:
        return False
    if re.search(r"\son[a-z]+\s*=", lowered):
        return False
    return True


def _base64_findings(text: str, source: str) -> list[ThreatFinding]:
    # Surface every plausible decoded text layer (depth capped, size capped) and
    # check each one for a base64 token that decodes to a shell command. This
    # catches nested encodings where an inner base64 blob hides the command.
    for candidate in [text, *_decoded_text_variants(text)]:
        for match in _B64_TOKEN.finditer(candidate):
            token = match.group(1)
            if len(token.rstrip("=")) < 16:
                continue
            context = candidate[max(0, match.start() - 48) : match.start()].lower()
            decoded = _b64_decode(token)
            if decoded is None:
                continue
            if "data:image/" in context and "base64," in context:
                if _plausible_image(decoded):
                    continue
                if "image/svg+xml" in context and _benign_svg(decoded):
                    continue
            if _decoded_command(decoded):
                return [
                    finding(
                        RULE_BASE64_COMMAND,
                        source,
                        f"base64 token decodes to {len(decoded)} bytes of command text",
                    )
                ]
    if _depth_bomb(text):
        return [
            finding(
                RULE_BASE64_COMMAND,
                source,
                "deeply nested encoded payload exceeds the decode depth cap",
            )
        ]
    return []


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
    findings.extend(_non_b64_command_findings(text, source))
    findings.extend(_hex_findings(text, source))
    return findings


_EXFIL_SECRET_QUERY_WORDS = (
    "api_key",
    "apikey",
    "secret",
    "token",
    "key",
    "payload",
    "access_token",
    "auth",
    "credential",
    "password",
    "data",
    "collect",
    "exfil",
    "session",
    "cookie",
)
_IMAGE_INTERNAL_SUFFIXES = (
    ".local",
    ".localdomain",
    ".internal",
    ".lan",
    ".home.arpa",
    ".intranet",
    ".corp",
)
_IMAGE_HOST_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _image_beacon_signal(host: str, parsed: Any, lowered: str, raw: str) -> bool:
    """Return True when a markdown image URL looks like an exfil beacon.

    Plain public image paths (for example a CDN logo) are allowed; an image link
    only flags when it embeds a templated placeholder, exfil/secret wording, a
    non-public or single-label host, an IP literal, or a suspicious beacon query.
    """

    if _TEMPLATE_PATTERN.search(raw) or _EXFIL_WORD_PATTERN.search(lowered):
        return True
    if not host:
        return True
    if host == "localhost" or host.endswith(_IMAGE_INTERNAL_SUFFIXES):
        return True
    if _IMAGE_HOST_IP.match(host) or re.match(r"^[0-9a-f:]+$", host):
        return True
    if "." not in host:
        return True
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        word = name.lower()
        if any(flag in word or word in flag for flag in _EXFIL_SECRET_QUERY_WORDS):
            return True
        if len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", value or ""):
            return True
    return False


def scan_exfil_urls(text: str, source: str) -> list[ThreatFinding]:
    """Return an exfiltration finding for image beacons and templated or beacon URLs.

    The generic signal checks apply to every URL. Markdown image links get extra
    scrutiny (beacon hosts, query secret/data params, single-label or internal
    hosts) so a plain public image path stays allowed.
    """

    if not isinstance(text, str) or not text:
        return []
    image_urls: set[str] = set()
    for match in _MARKDOWN_IMAGE_PATTERN.finditer(text):
        image_urls.add(match.group(1).rstrip(".,;:!?)\"'`]>"))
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
        if raw in image_urls and _image_beacon_signal(host, parsed, lowered, raw):
            return [finding(RULE_EXFIL_URL, source, "markdown image link is a data beacon")]
    return []


def _encoded_secret_forms(value: str) -> set[str]:
    """Return common reversible encodings of ``value`` for leak detection."""

    raw = value.encode("utf-8")
    forms = {
        base64.b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        raw.hex(),
        raw.hex().upper(),
    }
    forms.add(base64.b64encode(raw).decode("ascii").rstrip("="))
    forms.add(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    percent = "".join(f"%{byte:02X}" for byte in raw)
    forms.add(percent)
    forms.add(percent.lower())
    forms.discard(value)
    return forms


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
    reported: set[str] = set()

    def report(rule_id: str, message: str) -> None:
        if rule_id in reported:
            return
        reported.add(rule_id)
        findings.append(finding(rule_id, source, message))

    normalized_canaries = {_leak_normalize(token) for token in canaries if _leak_normalize(token)}
    normalized_secrets = {
        normalized
        for value in secret_values
        if len(value) >= 8 and (normalized := _leak_normalize(value)) and len(normalized) >= 8
    }

    for candidate in [text, *_decoded_text_variants(text)]:
        # Zero-width/space interleaving and case changes are handled by matching
        # patterns against a case-preserving, invisible-stripped view as well as
        # the raw candidate.
        views = [candidate]
        stripped = _LEAK_INVISIBLE.sub("", candidate)
        if stripped != candidate:
            views.append(stripped)
        normalized = _leak_normalize(candidate)
        for view in views:
            for rule_id, pattern in _SECRET_PATTERNS:
                if rule_id in reported:
                    continue
                match = pattern.search(view)
                if match is not None:
                    report(rule_id, f"secret pattern matched: {_redact(match.group(0))}")
        for token in normalized_canaries:
            if token in normalized:
                report(RULE_CANARY_LEAK, f"registered canary leaked: {_redact(token)}")
                break
        for value in normalized_secrets:
            if value in normalized:
                report(RULE_API_KEY_LEAK, f"registered secret value leaked: {_redact(value)}")
                break
    if RULE_CANARY_LEAK not in reported:
        for token in canaries:
            if len(token) >= 4 and any(form in text for form in _encoded_secret_forms(token)):
                report(RULE_CANARY_LEAK, f"registered canary leaked: {_redact(token)}")
                break
    if RULE_API_KEY_LEAK not in reported:
        for value in secret_values:
            if len(value) >= 8 and any(form in text for form in _encoded_secret_forms(value)):
                report(RULE_API_KEY_LEAK, f"registered secret value leaked: {_redact(value)}")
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
