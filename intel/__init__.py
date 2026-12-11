"""Threat intel clients and aggregation for TrustGate MCP Gate 2."""

from __future__ import annotations

from intel.aggregator import IntelReport, ThreatIntelService
from intel.errors import IntelUnavailable
from intel.kev import KevCatalog
from intel.osv import OsvClient
from intel.shodan import ShodanInternetDB, ShodanResult
from intel.virustotal import VirusTotalClient, VtVerdict
from intel.wellknown import WellknownCandidate, WellknownClient

__all__ = [
    "IntelReport",
    "IntelUnavailable",
    "KevCatalog",
    "OsvClient",
    "ShodanInternetDB",
    "ShodanResult",
    "ThreatIntelService",
    "VirusTotalClient",
    "VtVerdict",
    "WellknownCandidate",
    "WellknownClient",
]
