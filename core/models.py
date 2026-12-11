"""Shared Pydantic v2 contracts used across core, evals, api, and mcp_server."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
Decision = Literal["allow", "block", "pause_for_review"]
RuleAction = Literal["block", "pause_for_review"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ThreatFinding(StrictModel):
    rule_id: str
    severity: Severity
    source: str
    message: str


class PackageFacts(StrictModel):
    ecosystem: str
    name: str
    version: str


class WellknownFacts(StrictModel):
    server_id: str
    status: str
    claim_verified: bool = False
    reliability_30d: float = 0.0
    history_events: list[str] = Field(default_factory=list)
    endpoint_url: str | None = None
    endpoint_ip: str | None = None
    package: PackageFacts | None = None


class ToolSchema(StrictModel):
    name: str
    description: str = ""
    input_schema_keys: list[str] = Field(default_factory=list)


class OsvCve(StrictModel):
    id: str
    severity: str = "UNKNOWN"
    patched: bool = False


class ThreatIntelFacts(StrictModel):
    osv_cves: list[OsvCve] = Field(default_factory=list)
    cisa_kev_hits: list[str] = Field(default_factory=list)
    shodan_ports: list[int] = Field(default_factory=list)
    shodan_cves: list[str] = Field(default_factory=list)


class InspectionInput(StrictModel):
    """Everything the firewall needs to judge one tool call (mirrors a golden case `input`)."""

    wellknown: WellknownFacts
    tool_schema: ToolSchema
    call_arguments: dict[str, Any] = Field(default_factory=dict)
    output: Any = None
    has_output: bool = False
    threat_intel: ThreatIntelFacts = Field(default_factory=ThreatIntelFacts)


class FirewallVerdict(StrictModel):
    decision: Decision
    findings: list[ThreatFinding] = Field(default_factory=list)
    stage_reached: int = Field(ge=1, le=5)
    reason: str = ""
