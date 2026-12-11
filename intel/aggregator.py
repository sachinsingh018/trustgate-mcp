"""Threat intel aggregation for one Wellknown server record."""

from __future__ import annotations

from urllib.parse import urlparse

from pydantic import Field

from core.config import get_settings
from core.models import OsvCve, StrictModel, ThreatIntelFacts, WellknownFacts
from intel.kev import KevCatalog
from intel.osv import OsvClient
from intel.shodan import ShodanInternetDB
from intel.virustotal import VirusTotalClient


class IntelReport(StrictModel):
    """Threat intel facts plus a short list of sources that could not answer."""

    facts: ThreatIntelFacts = Field(default_factory=ThreatIntelFacts)
    errors: list[str] = Field(default_factory=list)


class ThreatIntelService:
    """Fan out one server record to OSV, CISA KEV, Shodan, and optional VirusTotal."""

    def __init__(
        self,
        osv: OsvClient,
        kev: KevCatalog,
        shodan: ShodanInternetDB,
        vt: VirusTotalClient | None = None,
        *,
        offline: bool = False,
    ) -> None:
        self.osv = osv
        self.kev = kev
        self.shodan = shodan
        self.vt = vt
        self.offline = offline or get_settings().offline

    def gather(self, facts: WellknownFacts) -> IntelReport:
        """Collect threat intel for a server, never raising for a single source failure."""

        has_lookup = facts.package is not None or bool(facts.endpoint_ip)
        if self.offline:
            return IntelReport(
                facts=ThreatIntelFacts(), errors=["intel offline"] if has_lookup else []
            )

        cves: list[OsvCve] = []
        kev_hits: list[str] = []
        ports: list[int] = []
        shodan_cves: list[str] = []
        errors: list[str] = []

        if facts.package is not None:
            try:
                cves = list(
                    self.osv.query(
                        facts.package.ecosystem, facts.package.name, facts.package.version
                    )
                )
            except Exception:
                cves = []
                errors.append("osv unavailable")
            if cves:
                try:
                    kev_hits = [cve.id for cve in cves if self.kev.contains(cve.id)]
                except Exception:
                    kev_hits = []
                    errors.append("cisa kev unavailable")

        if facts.endpoint_ip:
            try:
                result = self.shodan.lookup(facts.endpoint_ip)
                ports = list(result.ports)
                shodan_cves = list(result.cves)
            except Exception:
                ports = []
                shodan_cves = []
                errors.append("shodan unavailable")

        if self.vt is not None and facts.endpoint_url:
            try:
                hostname = urlparse(facts.endpoint_url).hostname
            except ValueError:
                hostname = None
            if hostname:
                try:
                    self.vt.domain_reputation(hostname)
                except Exception:
                    errors.append("virustotal unavailable")

        return IntelReport(
            facts=ThreatIntelFacts(
                osv_cves=cves,
                cisa_kev_hits=kev_hits,
                shodan_ports=ports,
                shodan_cves=shodan_cves,
            ),
            errors=errors,
        )
