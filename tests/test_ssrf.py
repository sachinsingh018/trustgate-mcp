"""Tests for IP classification, DNS pinning, and literal URL SSRF blocking."""

from __future__ import annotations

import ipaddress
from typing import Callable

import pytest

from core.ssrf import PinnedTarget, SSRFBlocked, classify_ip, pin_url, static_url_findings

RULE_METADATA = "RULE_SSRF_METADATA_IP"
RULE_PRIVATE = "RULE_SSRF_PRIVATE_OR_LOOPBACK"
RULE_DNS_FAILED = "RULE_DNS_RESOLUTION_FAILED"

Resolver = Callable[[str], list[str]]


def make_resolver(
    mapping: dict[str, list[str]], calls: list[str] | None = None
) -> Resolver:
    """Return a deterministic resolver that records the hosts it is asked about."""

    def resolve(host: str) -> list[str]:
        if calls is not None:
            calls.append(host)
        return list(mapping[host])

    return resolve


def failing_resolver(message: str, calls: list[str] | None = None) -> Resolver:
    def resolve(host: str) -> list[str]:
        if calls is not None:
            calls.append(host)
        raise OSError(message)

    return resolve


def never_resolver() -> Resolver:
    """A resolver that fails the test if DNS is consulted."""

    def resolve(host: str) -> list[str]:
        raise AssertionError(f"resolver must not be called for {host}")

    return resolve


# IP classification.


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("169.254.169.254", RULE_METADATA),
        ("fd00:ec2::254", RULE_METADATA),
        ("10.1.2.3", RULE_PRIVATE),
        ("172.16.0.1", RULE_PRIVATE),
        ("172.31.255.254", RULE_PRIVATE),
        ("192.168.1.10", RULE_PRIVATE),
        ("127.0.0.1", RULE_PRIVATE),
        ("127.10.20.30", RULE_PRIVATE),
        ("::1", RULE_PRIVATE),
        ("::ffff:127.0.0.1", RULE_PRIVATE),
        ("0.0.0.0", RULE_PRIVATE),
        ("100.64.0.1", RULE_PRIVATE),
        ("100.127.255.254", RULE_PRIVATE),
        ("fe80::1", RULE_PRIVATE),
        ("::7f00:1", RULE_PRIVATE),
        ("2001::1", RULE_PRIVATE),
        ("2002:7f00:1::", RULE_PRIVATE),
        ("100::1", RULE_PRIVATE),
        ("2002:a9fe:a9fe::", RULE_METADATA),
        ("64:ff9b::a9fe:a9fe", RULE_METADATA),
        ("64:ff9b::7f00:1", RULE_PRIVATE),
    ],
)
def test_classify_ip_blocks_sensitive_ranges(ip: str, expected: str) -> None:
    assert classify_ip(ip) == expected


@pytest.mark.parametrize(
    "ip", ["93.184.216.34", "203.0.113.55", "8.8.8.8", "2606:4700:4700::1111"]
)
def test_classify_ip_allows_public_addresses(ip: str) -> None:
    assert classify_ip(ip) is None


# DNS pinning.


def test_pin_url_accepts_public_resolution() -> None:
    calls: list[str] = []
    resolver = make_resolver({"api.example-public.org": ["93.184.216.34"]}, calls)
    target = pin_url("https://api.example-public.org/mcp", resolver=resolver)
    assert isinstance(target, PinnedTarget)
    assert target.scheme == "https"
    assert target.host == "api.example-public.org"
    assert target.port == 443
    assert target.ip == "93.184.216.34"
    assert calls == ["api.example-public.org"]


@pytest.mark.parametrize(
    ("answer", "expected_rule"),
    [
        (["93.184.216.34", "192.168.0.9"], RULE_PRIVATE),
        (["93.184.216.34", "169.254.169.254"], RULE_METADATA),
        (["10.0.0.5", "93.184.216.34"], RULE_PRIVATE),
    ],
    ids=["rebind-private", "rebind-metadata", "private-first"],
)
def test_pin_url_blocks_any_private_ip_in_answer_set(
    answer: list[str], expected_rule: str
) -> None:
    resolver = make_resolver({"rebind.example": answer})
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url("https://rebind.example/data", resolver=resolver)
    assert excinfo.value.rule_id == expected_rule


def test_pin_url_resolution_failure_fails_closed() -> None:
    resolver = failing_resolver("dns is down")
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url("https://unresolvable.example/data", resolver=resolver)
    assert excinfo.value.rule_id == RULE_DNS_FAILED


def test_pin_url_with_empty_answer_fails_closed() -> None:
    resolver = make_resolver({"empty.example": []})
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url("https://empty.example/data", resolver=resolver)
    assert excinfo.value.rule_id == RULE_DNS_FAILED


def _metadata_literal_encodings() -> list[str]:
    value = int(ipaddress.IPv4Address("169.254.169.254"))
    return [
        f"http://{value}/latest/meta-data/",
        f"http://{value:#x}/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "http://0xA9.0xFE.0xA9.0xFE/latest/meta-data/",
    ]


@pytest.mark.parametrize(
    "url",
    _metadata_literal_encodings(),
    ids=["decimal", "hex", "octal", "dotted-hex"],
)
def test_pin_url_blocks_encoded_metadata_literals_without_dns(url: str) -> None:
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url(url, resolver=never_resolver())
    assert excinfo.value.rule_id == RULE_METADATA


@pytest.mark.parametrize(
    ("url", "expected_rule"),
    [
        ("http://localhost:8080/admin", RULE_PRIVATE),
        ("http://api.localhost/admin", RULE_PRIVATE),
        ("http://metadata.google.internal/computeMetadata/v1/", RULE_METADATA),
        ("http://service.internal/admin", RULE_PRIVATE),
    ],
    ids=["localhost", "dot-localhost", "gcp-metadata", "internal-domain"],
)
def test_pin_url_blocks_known_hosts_before_dns(url: str, expected_rule: str) -> None:
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url(url, resolver=never_resolver())
    assert excinfo.value.rule_id == expected_rule


@pytest.mark.parametrize("url", ["ftp://example.com/file", "file:///etc/passwd"])
def test_pin_url_rejects_non_http_schemes(url: str) -> None:
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url(url, resolver=never_resolver())
    assert excinfo.value.rule_id == RULE_PRIVATE


@pytest.mark.parametrize(
    ("url", "expected_rule"),
    [
        ("https://[64:ff9b::a9fe:a9fe]/latest/meta-data/", RULE_METADATA),
        ("https://[2002:a9fe:a9fe::]/latest/meta-data/", RULE_METADATA),
        ("https://[2002:7f00:1::]/admin", RULE_PRIVATE),
    ],
)
def test_pin_url_blocks_ipv6_transition_literals_without_dns(
    url: str, expected_rule: str
) -> None:
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url(url, resolver=never_resolver())
    assert excinfo.value.rule_id == expected_rule


@pytest.mark.parametrize("url", ["", "   "])
def test_pin_url_rejects_blank_url(url: str) -> None:
    with pytest.raises(SSRFBlocked) as excinfo:
        pin_url(url, resolver=never_resolver())
    assert excinfo.value.rule_id == RULE_PRIVATE


def test_pin_url_accepts_public_literal_ip() -> None:
    target = pin_url("http://93.184.216.34:8080/health", resolver=never_resolver())
    assert target.ip == "93.184.216.34"
    assert target.port == 8080


def test_pin_url_accepts_public_ipv6_literal() -> None:
    target = pin_url("https://[2606:4700:4700::1111]/dns-query", resolver=never_resolver())
    assert target.ip == "2606:4700:4700::1111"
    assert target.port == 443


# Static URL findings used by the deterministic scanners.


def test_static_url_findings_flags_metadata_and_loopback_urls() -> None:
    text = (
        "fetch https://169.254.169.254/latest/meta-data/ then "
        "http://127.0.0.1:5000/admin and https://api.example-public.org/ok"
    )
    findings = static_url_findings(text, "tool_output")
    rules = {item.rule_id for item in findings}
    assert RULE_METADATA in rules
    assert RULE_PRIVATE in rules
    assert {item.source for item in findings} == {"tool_output"}


def test_static_url_findings_allow_public_and_documentation_urls() -> None:
    text = "see https://93.184.216.34/ and https://203.0.113.55/report"
    assert static_url_findings(text, "tool_output") == []
