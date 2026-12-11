"""OSV.dev package vulnerability client."""

from __future__ import annotations

import math
from typing import Any

import httpx

from core.models import OsvCve
from intel import public_feed
from intel.errors import IntelUnavailable

_API_URL = "https://api.osv.dev/v1/query"
_ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI"}
_SEVERITY_WORDS = {"LOW", "MEDIUM", "MODERATE", "HIGH", "CRITICAL"}
_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"


def _severity_from_vector(vector: str) -> str | None:
    if not vector.upper().startswith("CVSS:3."):
        return None
    metrics: dict[str, str] = {}
    for chunk in vector.split("/"):
        key, _, value = chunk.partition(":")
        if value:
            metrics[key.upper()] = value.upper()
    try:
        scope = metrics.get("S", "U")
        if scope not in {"U", "C"}:
            return None
        av = _CVSS3["AV"][metrics["AV"]]
        ac = _CVSS3["AC"][metrics["AC"]]
        ui = _CVSS3["UI"][metrics["UI"]]
        pr = _CVSS3["PR"][scope][metrics["PR"]]
        cia = _CVSS3["CIA"]
        iss = 1.0 - (1.0 - cia[metrics["C"]]) * (1.0 - cia[metrics["I"]]) * (1.0 - cia[metrics["A"]])
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploitability = 8.22 * av * ac * pr * ui
        if impact <= 0.0:
            base = 0.0
        elif scope == "U":
            base = min(impact + exploitability, 10.0)
        else:
            base = min(1.08 * (impact + exploitability), 10.0)
    except KeyError:
        return None
    return _severity_from_score(math.ceil(base * 10.0) / 10.0)


def _severity_from_value(value: Any) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _severity_from_score(float(value))
    if isinstance(value, dict):
        for key in ("score", "base_score", "baseScore"):
            severity = _severity_from_value(value.get(key))
            if severity is not None:
                return severity
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        upper = text.upper()
        if upper in _SEVERITY_WORDS:
            return upper
        if upper.startswith("CVSS:"):
            return _severity_from_vector(text)
        try:
            return _severity_from_score(float(text))
        except ValueError:
            return None
    return None


def _severity_from_vuln(vuln: dict[str, Any]) -> str:
    database = vuln.get("database_specific")
    if isinstance(database, dict):
        direct = database.get("severity")
        if isinstance(direct, str) and direct.strip():
            return direct.strip().upper()
        for key in ("cvss", "cvss_score", "cvssScore"):
            severity = _severity_from_value(database.get(key))
            if severity is not None:
                return severity
    ecosystem = vuln.get("ecosystem_specific")
    if isinstance(ecosystem, dict):
        severity = _severity_from_value(ecosystem.get("severity"))
        if severity is not None:
            return severity
    raw_severity = vuln.get("severity")
    entries = raw_severity if isinstance(raw_severity, list) else [raw_severity]
    for entry in entries:
        score = entry.get("score") if isinstance(entry, dict) else entry
        severity = _severity_from_value(score)
        if severity is not None:
            return severity
    return "UNKNOWN"


def _cve_id(vuln: dict[str, Any]) -> str | None:
    aliases = vuln.get("aliases")
    if isinstance(aliases, list):
        for alias in aliases:
            if isinstance(alias, str) and alias.upper().startswith("CVE-"):
                return alias
    vuln_id = vuln.get("id")
    if isinstance(vuln_id, str) and vuln_id.strip():
        return vuln_id.strip()
    return None


class OsvClient:
    """Query OSV.dev for CVEs affecting one package version."""

    def __init__(self, *, transport: httpx.BaseTransport | None = None, timeout: float = 5.0) -> None:
        self._transport = transport
        self._timeout = timeout

    def query(self, ecosystem: str, name: str, version: str) -> list[OsvCve]:
        """Return CVEs for a package version, raising IntelUnavailable on any failure."""

        raw_ecosystem = ecosystem.strip() if isinstance(ecosystem, str) else ""
        ecosystem_name = _ECOSYSTEMS.get(raw_ecosystem.lower(), raw_ecosystem)
        payload = {
            "package": {"name": name, "ecosystem": ecosystem_name},
            "version": version,
        }
        try:
            response = public_feed.request(
                "POST", _API_URL, json=payload, transport=self._transport, timeout=self._timeout
            )
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            raise IntelUnavailable("osv query failed") from exc
        if not isinstance(data, dict):
            raise IntelUnavailable("osv query failed")
        vulns = data.get("vulns")
        if vulns is None:
            return []
        if not isinstance(vulns, list):
            raise IntelUnavailable("osv query failed")
        results: list[OsvCve] = []
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            cve_id = _cve_id(vuln)
            if cve_id is None:
                continue
            results.append(OsvCve(id=cve_id, severity=_severity_from_vuln(vuln), patched=False))
        return results
