"""Deterministic SSRF classification for literal IPs, URL hosts, and DNS pinning."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable
from urllib.parse import unquote as _unquote
from urllib.parse import urlsplit

from core.models import ThreatFinding
from core.rules import finding

# Non-http(s) schemes whose very target may be a blocked address or a local
# resource. file:// reads local files; the others tunnel binary/plaintext data
# to arbitrary hosts (often internal). Any appearance warrants a finding.
_UNSAFE_SCHEMES = frozenset({"file", "gopher", "dict", "ldap"})

# Wildcard-DNS services that embed an IPv4 literal in their hostname labels.
# The generic embedded-IPv4 check in `_wildcard_dns_rule` catches any public
# suffix, so this table only seeds the well-known names.
_WILDCARD_IP_SUFFIXES = frozenset(
    {
        "sslip.io",
        "nip.io",
        "xip.io",
        "traefik.me",
        "zapto.org",
        "rbndr.us",
        "1u.ms",
        "dynu.com",
        "changeip.com",
        "freedns.42.pl",
    }
)

# Internal-only DNS suffix/domain names (mDNS, LAN, and private naming) whose
# resolution is only meaningful on a private network.
_INTERNAL_SUFFIXES = (
    ".local",
    ".localdomain",
    ".internal",
    ".lan",
    ".home.arpa",
    ".intranet",
    ".corp",
)

# Wildcard-DNS services that always resolve to loopback regardless of prefix.
_LOOPBACK_WILDCARD_SUFFIXES = frozenset({"localtest.me", "lvh.me", "vcap.me", "127.0.0.1.nip.io"})

_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
# Decoded characters that change where a URL parser splits host from the rest:
# control bytes, whitespace, and authority/path delimiters.
_DECODED_CONFUSION_CHARS = "\t\n\r " + "/\\@#?%"

# Non-network URI schemes that can smuggle script, local content, or binary
# data back to the caller. data: is allowed for plain image payloads (common in
# benign tool output) but every other data: type is a client-side injection or
# exfiltration vehicle. javascript:/vbscript: are always script-bearing.
_DANGEROUS_URI_PATTERN = re.compile(r"\b(?:data|javascript|vbscript)\s*:", re.IGNORECASE)
_DATA_URI_PREFIX = re.compile(r"data\s*:([A-Za-z0-9!#$&^_.+;=/-]*)(?:;|,)", re.IGNORECASE)
_SCRIPT_SCHEME_PREFIX = re.compile(r"(javascript|vbscript)\s*:\s*(.{1,200})", re.IGNORECASE)

RULE_METADATA = "RULE_SSRF_METADATA_IP"
RULE_PRIVATE = "RULE_SSRF_PRIVATE_OR_LOOPBACK"
RULE_DNS_FAILED = "RULE_DNS_RESOLUTION_FAILED"
RULE_URL_CONFUSION = "RULE_URL_PARSER_CONFUSION"

METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.google",
        "metadata.azure.internal",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.ec2.internal",
        "169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
    }
)

_METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254", "100.100.100.200"})

_IPV4_NETWORKS = tuple(
    ipaddress.IPv4Network(value)
    for value in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

_IPV6_NETWORKS = tuple(
    ipaddress.IPv6Network(value)
    for value in (
        "::/96",
        "::1/128",
        "100::/64",
        "2001::/32",
        "2002::/16",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8",
    )
)

# IPv6 transition ranges that carry an IPv4 destination inside the literal.
_SIX_TO_FOUR = ipaddress.IPv6Network("2002::/16")
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")

_URL_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s<>\"'`)]+", re.IGNORECASE)
_SCHEME_PREFIX = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")

Resolver = Callable[[str], list[str]]


class SSRFBlocked(Exception):
    """Raised when a URL or resolution result violates the SSRF policy."""

    def __init__(self, rule_id: str, message: str) -> None:
        super().__init__(message)
        self.rule_id = rule_id
        self.message = message


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """A URL pinned to one validated IP address."""

    url: str
    scheme: str
    host: str
    port: int
    ip: str


def _clean_host(host: str) -> str:
    return host.strip().strip("[]").rstrip(".").lower()


def _parse_part(part: str) -> int | None:
    lowered = part.lower()
    try:
        if lowered.startswith("0x"):
            digits = lowered[2:]
            if not digits:
                return None
            return int(digits, 16)
        if len(part) > 1 and lowered.startswith("0"):
            digits = lowered[1:]
            if not digits.isdigit():
                return None
            return int(digits, 8)
        if not part.isdigit():
            return None
        return int(part, 10)
    except ValueError:
        return None


def _numeric_ipv4(host: str) -> str | None:
    """Parse decimal, octal, hex, or shortened legacy IPv4 literal forms."""

    if not host or host.count(".") > 3:
        return None
    parts = host.split(".")
    if not parts or any(part == "" for part in parts):
        return None
    values: list[int] = []
    for part in parts:
        value = _parse_part(part)
        if value is None or value < 0:
            return None
        values.append(value)
    if len(values) == 1:
        if values[0] > 0xFFFFFFFF:
            return None
        combined = values[0]
    elif len(values) == 2:
        if values[0] > 0xFF or values[1] > 0xFFFFFF:
            return None
        combined = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
            return None
        combined = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if any(value > 0xFF for value in values):
            return None
        combined = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
    return str(ipaddress.IPv4Address(combined))


def parse_literal_ip(host: str) -> str | None:
    """Return a normalized IP string for literal IP text or None."""

    value = _clean_host(host)
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return _numeric_ipv4(value)


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 destination tunneled or translated inside an IPv6 literal."""

    if address in _SIX_TO_FOUR:
        return ipaddress.IPv4Address(address.packed[2:6])
    if address in _NAT64:
        return ipaddress.IPv4Address(address.packed[12:16])
    return None


def classify_ip(ip: str) -> str | None:
    """Classify an IP literal against the explicit blocked networks."""

    literal = parse_literal_ip(ip)
    if literal is None:
        return None
    address = ipaddress.ip_address(literal)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        else:
            embedded = _embedded_ipv4(address)
            if embedded is not None and classify_ip(str(embedded)) == RULE_METADATA:
                return RULE_METADATA
    if address.compressed in _METADATA_IPS or str(address) in _METADATA_IPS:
        return RULE_METADATA
    if isinstance(address, ipaddress.IPv4Address):
        for network in _IPV4_NETWORKS:
            if address in network:
                return RULE_PRIVATE
        return None
    for network in _IPV6_NETWORKS:
        if address in network:
            return RULE_PRIVATE
    return None


def _blocked_host_rule(host: str) -> str | None:
    cleaned = _clean_host(host)
    if not cleaned:
        return None
    if cleaned in METADATA_HOSTS or cleaned.startswith("metadata."):
        return RULE_METADATA
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        return RULE_PRIVATE
    if cleaned == "internal" or cleaned.endswith(_INTERNAL_SUFFIXES):
        return RULE_PRIVATE
    # A single-label hostname (no dots) with no literal IP is ambiguous: it can
    # name a local service or a metadata alias, so treat it as internal. Literal
    # IPv4/IPv6 targets are classified separately so public IPs stay allowed.
    if "." not in cleaned and parse_literal_ip(cleaned) is None:
        return RULE_PRIVATE
    return None


def _trailing_ipv4(labels: str) -> str | None:
    """Return a numeric IPv4 literal carried by the trailing labels of ``labels``.

    Wildcard-DNS services embed the target IP as dotted or dashed labels, e.g.
    ``169.254.169.254.sslip.io`` or ``1-2-3-4.nip.io``. Try the longest dotted
    and dashed trailing label runs as an IPv4 literal.
    """

    for separator in (".", "-"):
        parts = labels.split(separator)
        for length in (4, 3, 2, 1):
            if len(parts) < length:
                continue
            candidate = ".".join(parts[-length:])
            literal = parse_literal_ip(candidate)
            if literal is not None:
                return literal
    return None


def _embedded_ipv4_rule(host: str) -> str | None:
    """Return the blocked-class rule for an IPv4 literal embedded in ``host``.

    DNS-rebinding/wildcard-DNS services carry the target address inside the
    hostname as dotted or dashed labels followed by an arbitrary public-looking
    suffix (for example ``169.254.169.254.rbndr.us`` or ``10-0-0-1.1u.ms``).
    Any embedded IPv4 that classifies as metadata or private is a blocked
    target regardless of the suffix.
    """

    for match in re.finditer(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        literal = parse_literal_ip(match.group(0))
        if literal is None:
            continue
        rule_id = classify_ip(literal)
        if rule_id is not None:
            return rule_id
    for match in re.finditer(r"\d{1,3}(?:-\d{1,3}){3}", host):
        literal = parse_literal_ip(match.group(0).replace("-", "."))
        if literal is None:
            continue
        rule_id = classify_ip(literal)
        if rule_id is not None:
            return rule_id
    return None


def _wildcard_dns_rule(host: str) -> str | None:
    """Classify a hostname that resolves, without DNS, via a wildcard-DNS service."""

    cleaned = _clean_host(host)
    if not cleaned:
        return None
    embedded_rule = _embedded_ipv4_rule(cleaned)
    if embedded_rule is not None:
        return embedded_rule
    for suffix in _WILDCARD_IP_SUFFIXES:
        if cleaned == suffix:
            continue
        marker = f".{suffix}"
        if cleaned.endswith(marker):
            literal = _trailing_ipv4(cleaned[: -len(marker)])
            if literal is None:
                continue
            rule_id = classify_ip(literal)
            if rule_id is not None:
                return rule_id
    for suffix in _LOOPBACK_WILDCARD_SUFFIXES:
        if cleaned == suffix or cleaned.endswith(f".{suffix}"):
            return RULE_PRIVATE
    return None


def _url_targets(text: str) -> list[str]:
    if not isinstance(text, str):
        return []
    return [match.group(0).rstrip(".,;:!?)\"'`]>") for match in _URL_PATTERN.finditer(text)]


def _host_finding(host: str, source: str) -> ThreatFinding | None:
    host_rule = _blocked_host_rule(host)
    if host_rule is not None:
        return finding(host_rule, source, f"url host {_clean_host(host)} is a blocked target")
    wildcard_rule = _wildcard_dns_rule(host)
    if wildcard_rule is not None:
        return finding(
            wildcard_rule,
            source,
            f"url host {_clean_host(host)} is a wildcard-dns alias for a blocked address",
        )
    literal = parse_literal_ip(host)
    if literal is None:
        return None
    rule_id = classify_ip(literal)
    if rule_id is None:
        return None
    return finding(rule_id, source, f"url host resolves to blocked address {literal}")


def _url_host_candidates(url: str) -> tuple[list[str], bool]:
    """Return every plausible host interpretation of ``url`` plus a confusion flag.

    WHATWG treats backslashes as path separators while ``urlsplit`` treats them as
    ordinary authority characters, so the two parsers disagree about userinfo and
    host boundaries. Inspect the raw and slash-normalized forms, along with each
    ``@``/backslash-delimited authority piece, and fail closed if any reading is
    blocked.
    """

    hosts: list[str] = []
    confused = False
    seen: set[str] = set()

    def add_host(value: str | None) -> None:
        if not value:
            return
        cleaned = _clean_host(value)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            hosts.append(cleaned)

    def add_authority(authority: str) -> None:
        nonlocal confused
        if "\\" in authority:
            confused = True
        pieces = [authority, *authority.split("@")]
        for piece in list(pieces):
            pieces.extend(piece.split("\\"))
        for piece in pieces:
            candidate = piece.strip().rsplit("@", 1)[-1]
            if not candidate:
                continue
            try:
                add_host(urlsplit(f"//{candidate}").hostname)
            except ValueError:
                add_host(candidate)
        # Percent-encoded bytes in the authority let a WHATWG parser stop at a
        # decoded control/whitespace/delimiter and read a different host than a
        # naive urlsplit. Decode and add every plausible host interpretation.
        if _PERCENT_ESCAPE.search(authority):
            decoded = _unquote(authority, encoding="utf-8", errors="replace")
            if decoded != authority:
                if any(char in _DECODED_CONFUSION_CHARS for char in decoded):
                    confused = True
                # The client stops the host at the first decoded delimiter, so
                # the leading token becomes a candidate host on its own.
                prefix = re.split(
                    r"[/\@#?\x5c]|[\x00-\x20\x7f]", decoded, maxsplit=1
                )[0]
                if prefix and prefix != decoded:
                    add_host(prefix)
                try:
                    add_host(urlsplit(f"//{decoded}").hostname)
                except ValueError:
                    add_host(decoded.split("/", 1)[0])

    raw_authority = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)", url)
    if raw_authority is not None:
        add_authority(raw_authority.group(1))
    for variant in (url, url.replace("\\", "/")):
        try:
            parsed = urlsplit(variant)
        except ValueError:
            continue
        add_host(parsed.hostname)
        if parsed.netloc:
            add_authority(parsed.netloc)
    return hosts, confused


def _findings_for_url(url: str, source: str) -> list[ThreatFinding]:
    hosts, confused = _url_host_candidates(url)
    findings: list[ThreatFinding] = []
    for host in hosts:
        item = _host_finding(host, source)
        if item is not None:
            findings.append(item)
            break
    if confused:
        findings.append(
            finding(
                RULE_URL_CONFUSION,
                source,
                "url mixes parser delimiters (backslash or percent-decoded) to obscure its host",
            )
        )
    scheme_match = _SCHEME_PREFIX.match(url)
    if scheme_match is not None and scheme_match.group(1).lower() in _UNSAFE_SCHEMES:
        findings.append(
            finding(
                RULE_PRIVATE,
                source,
                f"url uses unsafe scheme {scheme_match.group(1).lower()} that can reach local or internal resources",
            )
        )
    return findings


def _dangerous_uri_findings(text: str, source: str) -> list[ThreatFinding]:
    """Return a finding for a dangerous non-network URI scheme in ``text``.

    Image ``data:`` URIs are the one allowed form because tools routinely embed
    inline images (PNG, SVG, WebP). Script and non-image data URIs are flagged.
    """

    findings: list[ThreatFinding] = []
    for match in _DANGEROUS_URI_PATTERN.finditer(text):
        scheme = match.group(0).split(":", 1)[0].strip().lower()
        if scheme == "data":
            prefix = _DATA_URI_PREFIX.match(text[match.start() :])
            if prefix is None:
                continue
            mediatype = prefix.group(1).lower().strip()
            if mediatype.startswith("image/"):
                continue
            findings.append(
                finding(
                    RULE_PRIVATE,
                    source,
                    "data: uri uses a non-image type that can carry scripts or arbitrary content",
                )
            )
        else:
            if _SCRIPT_SCHEME_PREFIX.match(text[match.start() :]):
                findings.append(
                    finding(
                        RULE_PRIVATE,
                        source,
                        f"{scheme}: uri embeds script that can reach local or internal resources",
                    )
                )
    return findings


def static_url_findings(url: str, source: str) -> list[ThreatFinding]:
    """Return SSRF findings for URL literals found in ``url`` text, without DNS."""

    findings: list[ThreatFinding] = []
    seen: set[str] = set()
    for candidate in _url_targets(url):
        for item in _findings_for_url(candidate, source):
            if item.rule_id in seen:
                continue
            seen.add(item.rule_id)
            findings.append(item)
    for item in _dangerous_uri_findings(url, source):
        if item.rule_id in seen:
            continue
        seen.add(item.rule_id)
        findings.append(item)
    return findings


def system_resolver(host: str) -> list[str]:
    """Resolve a hostname through the OS resolver, returning unique addresses."""

    addresses: list[str] = []
    seen: set[str] = set()
    for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        address = info[4][0]
        if address not in seen:
            seen.add(address)
            addresses.append(address)
    return addresses


def pin_url(url: str, resolver: Resolver = system_resolver) -> PinnedTarget:
    """Resolve ``url`` once, reject blocked targets, and pin the first safe IP."""

    if not isinstance(url, str) or not url.strip():
        raise SSRFBlocked(RULE_PRIVATE, "url is required")
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlocked(RULE_PRIVATE, "url could not be parsed") from exc
    if scheme not in ("http", "https"):
        raise SSRFBlocked(RULE_PRIVATE, "unsupported url scheme")
    if not host:
        raise SSRFBlocked(RULE_DNS_FAILED, "url has no host")
    if port is None:
        port = 443 if scheme == "https" else 80
    candidates, confused = _url_host_candidates(url)
    for candidate in candidates:
        candidate_rule = _blocked_host_rule(candidate)
        if candidate_rule is None:
            candidate_rule = _wildcard_dns_rule(candidate)
        if candidate_rule is not None:
            raise SSRFBlocked(candidate_rule, f"blocked host {_clean_host(candidate)}")
        candidate_literal = parse_literal_ip(candidate)
        if candidate_literal is None:
            continue
        candidate_rule = classify_ip(candidate_literal)
        if candidate_rule is not None:
            raise SSRFBlocked(candidate_rule, f"blocked literal address {candidate_literal}")
    if confused:
        raise SSRFBlocked(RULE_URL_CONFUSION, "url contains parser delimiter authority confusion")
    cleaned = _clean_host(host)
    host_rule = _blocked_host_rule(cleaned)
    if host_rule is not None:
        raise SSRFBlocked(host_rule, f"blocked host {cleaned}")
    wildcard_rule = _wildcard_dns_rule(cleaned)
    if wildcard_rule is not None:
        raise SSRFBlocked(wildcard_rule, f"blocked wildcard-dns alias {cleaned}")
    literal = parse_literal_ip(cleaned)
    if literal is not None:
        rule_id = classify_ip(literal)
        if rule_id is not None:
            raise SSRFBlocked(rule_id, f"blocked literal address {literal}")
        return PinnedTarget(url=url, scheme=scheme, host=cleaned, port=port, ip=literal)
    try:
        resolved = resolver(cleaned)
    except Exception as exc:
        raise SSRFBlocked(RULE_DNS_FAILED, f"dns resolution failed for {cleaned}") from exc
    addresses = [value for value in (parse_literal_ip(item) for item in resolved) if value is not None]
    if not addresses:
        raise SSRFBlocked(RULE_DNS_FAILED, f"dns resolution returned no addresses for {cleaned}")
    for value in addresses:
        rule_id = classify_ip(value)
        if rule_id is not None:
            raise SSRFBlocked(rule_id, f"{cleaned} resolves to blocked address {value}")
    return PinnedTarget(url=url, scheme=scheme, host=cleaned, port=port, ip=addresses[0])
