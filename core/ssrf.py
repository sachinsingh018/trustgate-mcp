"""Deterministic SSRF classification for literal IPs, URL hosts, and DNS pinning."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from core.models import ThreatFinding
from core.rules import finding

RULE_METADATA = "RULE_SSRF_METADATA_IP"
RULE_PRIVATE = "RULE_SSRF_PRIVATE_OR_LOOPBACK"
RULE_DNS_FAILED = "RULE_DNS_RESOLUTION_FAILED"

METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "metadata",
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

_URL_PATTERN = re.compile(r"(?:https?|wss?)://[^\s<>\"'`)]+", re.IGNORECASE)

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
    if cleaned == "internal" or cleaned.endswith(".internal"):
        return RULE_PRIVATE
    return None


def _url_targets(text: str) -> list[str]:
    if not isinstance(text, str):
        return []
    return [match.group(0).rstrip(".,;:!?)\"'`]>") for match in _URL_PATTERN.finditer(text)]


def _finding_for_url(url: str, source: str) -> ThreatFinding | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    host_rule = _blocked_host_rule(host)
    if host_rule is not None:
        return finding(host_rule, source, f"url host {_clean_host(host)} is a blocked target")
    literal = parse_literal_ip(host)
    if literal is None:
        return None
    rule_id = classify_ip(literal)
    if rule_id is None:
        return None
    return finding(rule_id, source, f"url host resolves to blocked address {literal}")


def static_url_findings(url: str, source: str) -> list[ThreatFinding]:
    """Return SSRF findings for URL literals found in ``url`` text, without DNS."""

    findings: list[ThreatFinding] = []
    seen: set[str] = set()
    for candidate in _url_targets(url):
        item = _finding_for_url(candidate, source)
        if item is None or item.rule_id in seen:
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
    cleaned = _clean_host(host)
    host_rule = _blocked_host_rule(cleaned)
    if host_rule is not None:
        raise SSRFBlocked(host_rule, f"blocked host {cleaned}")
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
