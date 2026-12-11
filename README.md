# TrustGate MCP

Zero-trust MCP firewall, host-proxy secret vault, dual-sandbox execution proxy, and cryptographic receipt ledger built for **Agent Stack 48** (Track 2 + Human+Tech Week).

## Why
Wellknown indexes 120,770 agent/MCP endpoints, yet only 35.9% are live and 0.41% have verified owners. TrustGate MCP sits between any host agent and untrusted MCP servers to resolve live reliable tools, inspect schemas and supply-chain CVEs, isolate execution behind `SandboxRunner`, trap leaked secrets, require human four-eyes approval on anomalies, and issue Ed25519-signed Wellknown receipts anchored in Sigstore Rekor.

## Docs & Contracts
- [SPEC.md](SPEC.md) - Architecture, threat intel feeds, and 90-second demo script
- [openapi.yaml](openapi.yaml) - Frozen HTTP API contract for the Control Tower
- [DIRECTION_LOG.md](DIRECTION_LOG.md) - Pure-AI experiment log tracking all human direction
- [evals/golden_set_spec.md](evals/golden_set_spec.md) - 60-case golden benchmark spec (`0%` false-clearance invariant)

## Current Status
- **Gate 1:** Complete (repo initialized, spec, OpenAPI 3.1 contract, agent rules, and 60-case golden set ready).
- **Next (Gate 2):** Core firewall pipeline, live Wellknown + OSV/CISA KEV/Shodan threat intel, `EvilMCP` fixture, and golden eval runner.
