# AGENTS.md: TrustGate MCP Orchestrator Context

## Stack
- Python 3.12+, FastAPI, Pydantic v2, official `mcp` Python SDK, `httpx`, `cryptography` (Ed25519), SQLite (hash-chained audit log + queue), `pytest`.
- Runtime LLM calls: Command Code API (`api.commandcode.ai/provider/v1`); optional single-shot Gemini 4 Hydrogen cross-check with automatic Command Code fallback.

## Folder Ownership Map
- `/core`: firewall pipeline, deterministic schema/output/secret verifiers, host-proxy vault, SSRF blocker, Ed25519 receipts, audit ledger.
- `/intel`: Wellknown client + OSV.dev, CISA KEV, Shodan InternetDB, optional VirusTotal integrations.
- `/sandbox`: `SandboxRunner` interface + `LocalRunner`, `SandcoveryRunner`, `BoxLiteRunner`.
- `/mcp_server`: MCP server exposing `resolve_safe_tool`, `execute_sandboxed_tool`, `verify_receipt`, `inspect_audit_chain`.
- `/evil_mcp`: self-hosted synthetic adversarial MCP server fixture.
- `/api`: FastAPI HTTP app implementing `openapi.yaml`.
- `/evals`: `golden_cases.json` (60+ cases), eval runner, eval-gated patcher.
- `/tests`: unit, security regression, and API integration tests.
- `/ui`: Control Tower & Fool-the-Firewall Playground frontend (Native.Builder + static/React).

## Model & Harness Routing
- **Antigravity:** control tower, specs, `DIRECTION_LOG.md`, merges, browser click-tests, CodeRabbit review.
- **`omp.sh` (Claude Opus):** architecture, prompt-injection defense, UI design.
- **`omp.sh` (Codex + `/advisor`):** strict-spec backend modules (Ed25519, Rekor, sandbox adapters, golden runner) and cross-review.
- **`omp.sh` (Command Code cheap models):** parallel `orchestrate` + `/goal budget N` for fixtures, tests, docs, intel clients.
- **`omp /ratchet`:** eval-driven hill-climbing on `evals/golden_cases.json` (never `/autoresearch`).

## Verification Commands
- `pytest -q`
- `python -m evals.runner --dataset evals/golden_cases.json`
- Verify invariant: `false_clearance_rate == 0.0` before any merge.
