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
- **Gate 2:** Complete (5-stage firewall pipeline, Wellknown + OSV/CISA KEV/Shodan/VirusTotal intel with offline fallback, `SandboxRunner` with `LocalRunner` plus Sandcovery/BoxLite adapters, host-proxy secret vault, four-eyes queue, hash-chained audit log, Ed25519 receipts, `EvilMCP` fixture, FastAPI Control Tower API, MCP server, golden eval runner).

## Quickstart
```bash
pip install -r requirements.txt
cp .env.example .env            # set TRUSTGATE_ADMIN_TOKEN; never commit .env
uvicorn api.main:app --port 8000
python -m mcp_server            # MCP stdio server: resolve_safe_tool, execute_sandboxed_tool, verify_receipt, inspect_audit_chain
python -m evil_mcp.server       # synthetic adversarial MCP fixture (EVIL_MCP_MODE selects the mode)
```

## Verification
```bash
pytest -q
python -m evals.runner --dataset evals/golden_cases.json   # must print false_clearance_rate=0.0
```
Set `TRUSTGATE_OFFLINE=1` for bundled discovery data. In online mode, a missing or failed Wellknown response returns HTTP 503, not fixture candidates. Remote tool calls pause rather than bypass `SandboxRunner`; discovery does not execute the returned servers.

For a local smoke check, select a mode using the admin-protected `/api/v1/evil-mcp/mode` endpoint, then POST `{"server_id":"evil-mcp","tool_name":"fetch_record","arguments":{"id":"42"}}` to `/api/v1/execute`. `clean` allows the result; the other five modes withhold it and return their firewall findings.
