# TrustGate MCP

Zero-trust MCP firewall, host-proxy secret vault, dual-sandbox execution proxy, and cryptographic receipt ledger built for **Agent Stack 48** (Track 2 + Human+Tech Week).

## Why
Wellknown indexes 120,770 agent/MCP endpoints, yet only 35.9% are live and 0.41% have verified owners. TrustGate MCP sits between any host agent and untrusted MCP servers to resolve live reliable tools, inspect schemas and supply-chain CVEs, isolate execution behind `SandboxRunner`, trap leaked secrets, require human four-eyes approval on anomalies, and issue Ed25519-signed receipts in Wellknown's v1 format.

## Docs & Contracts
- [SPEC.md](SPEC.md) - Architecture, threat intel feeds, and 90-second demo script
- [openapi.yaml](openapi.yaml) - Frozen HTTP API contract for the Control Tower
- [DIRECTION_LOG.md](DIRECTION_LOG.md) - Pure-AI experiment log tracking all human direction
- [evals/golden_set_spec.md](evals/golden_set_spec.md) - Golden benchmark spec, written for the first 60 cases; the set now has 120 (`0%` false-clearance invariant)

## Adopt in one line
Route every MCP call your agent makes through TrustGate by adding one server to your `mcp.json`:
```json
{ "mcpServers": { "trustgate": { "command": "python", "args": ["-m", "mcp_server"] } } }
```
Step-by-step with Claude Code, including watching an attack get blocked: [docs/real-client.md](docs/real-client.md).
Paste your existing `mcp.json` into the **Scan Your mcp.json** tab to get an A to F grade and a wrapped config with secrets moved into vault handles.

## Architecture
```mermaid
flowchart LR
    subgraph G[TrustGate MCP]
        direction TB
        S1[1. Resolve & rank<br/>Wellknown + SquareCB router] --> S2[2. Inspect<br/>deterministic rules, OSV, CISA KEV, Shodan]
        S2 --> S3[3. Contain<br/>SandboxRunner + host-proxy vault + SSRF pinning]
        S3 --> S4[4. Verify<br/>secret, canary, taint, LLM checker]
        S4 --> S5[5. Prove<br/>Ed25519 receipt + hash-chained audit]
    end
    A[Host AI agent] -->|MCP call| G
    S3 --> SB[(local / Sandcovery / BoxLite)]
    S4 -->|anomaly| Q[Four-eyes human queue]
    Q -->|reject| P[Learned policy, every agent inherits]
    S5 --> W[Wellknown v1 receipts]
    G -->|allow / block / pause| A
```

## Results (Dec 12, 2026)
- **Golden eval:** 120 cases (60 benign, 60 adversarial), `policy_f1=1.0`, `benign_precision=1.0`, `false_clearance_rate=0.0`. A replay that errors out counts as a failure, not as a successful block.
- **Self-hardening:** 3 Red vs Blue rounds; false clearance before each Blue patch was 0.225, 0.2 and 0.1667, and 0.0 after each.
- **Unseen held-out eval (rules only):** `python -m evals.heldout score --split test` runs the deterministic firewall on public text it was never tuned on (sources and frozen hashes in [evals/heldout/SOURCES.md](evals/heldout/SOURCES.md)). On 650 attacks from `xTRam1/safe-guard-prompt-injection` the rules caught **11.8%** placed in a tool description and 11.5% in a tool output, with 0.7% benign escalation (10 of 1,410) in descriptions and 0 of 42 real tool descriptions from the official MCP servers escalated (first, frozen measurement). Those 10 false alarms and 174 more on real servers (see the Wellknown scan below) came from one regex precedence bug in the shadowing rule (`\bprefer|prioritize|favor this tool` matched any text containing "prefer"). After the fix (commit with `tests/test_shadowing_directive_regex.py`): **10.6%** caught in descriptions, 11.5% in outputs, benign escalation **0.1%** (1 of 1,410). The fix cost 8 accidental catches. Note that the second measurement is no longer fully unseen, because the same rule explained the earlier false alarms. On the dev split (263 attacks from `deepset/prompt-injections`, many in German) the catch rate is about 1%. Read this honestly: these attacks are chat-style prompt injection and social engineering, not MCP-specific tool poisoning (which the golden set covers), so the rules are strong on MCP-shaped attacks and weak on paraphrased natural-language injection. That is the gap the escalate-only classifier targets.
- **Escalate-only ML gate (ablation on the frozen held-out test split, 650 attacks, 1,410 benign, 42 real MCP tool descriptions):** a 604 KB hashed n-gram logistic regression (`core/ml_gate.py`, pure Python, about 15 MB RAM, p50 1.2 ms and p95 13 ms per text on a laptop) that can only add a pause, never allow or block. Reproduce with `python -m evals.heldout score --split test --ml shipped`.

  | Pipeline | Attacks caught (description / output) | Benign escalated (description / output) | Real MCP descriptions escalated |
  |---|---|---|---|
  | Rules only | 10.6% / 11.5% | 0.1% / 0.0% | 0 of 42 |
  | + ML trained on deepset only (cross-source) | 27.4% / 28.5% | 16.5% / 16.5% | 0 of 42 (not shipped) |
  | **+ shipped ML (deepset + same-family train split)** | **86.0% / 86.0%** | 0.1% / 0.0% | 0 of 42 |

  Honest reading: the shipped model's 86% is on the same synthetic generator it was trained on, so it is a same-family number. A model trained on a different source (row 2) transfers poorly and floods benign text with pauses, so it was not shipped. The threshold is forced high (0.989) because defensive docs that quote attacks look like attacks to any text model; the golden benign set must stay at zero escalations, and it does (`false_clearance_rate=0.0`, `benign_precision=1.0`).
- **Real-world Wellknown scan (read-only, public metadata):** `python -m evals.wellknown_scan collect` then `analyze` samples live MCP records across all 18 categories (the index caps paging at offset 10,000, so this is a seeded stratified sample, not the whole index) and runs the firewall rules plus the ML gate over each tool's description. Only Wellknown's own API is called; no third-party server is contacted. Sample: **1,700 records of 40,244 live MCP records, 1,554 exposing tools, 27,511 tool descriptions**. **74% (20,391) of descriptions sit at the index's 160 character cap**, so metadata-only vetting cannot see the text an agent actually reads. Wellknown's own hidden-text check found 1 concealed item in 1,554 servers. Our rules plus ML flagged 13 records (0.8%) after the regex fix, and on manual review **all 21 flagged tools were false positives** (9 ML on benign tools, 9 from one Persian-language server where zero-width non-joiners are normal typography, 2 URL templates, 1 pattern misfire), so we found no confirmed malicious description in the visible text. Before the fix the same scan flagged 122 records, which is how the regex bug was found. Per-server detail stays local under `var/` and is not published, because a heuristic flag is not proof of malice. The takeaway is not that the index is clean: the visible metadata is mostly benign and truncated, and the attacks arrive at runtime (changed tool surfaces, poisoned outputs, exfiltration), which is where a runtime firewall works.
- **Real MCP servers listed from BoxLite microVMs:** `python -m evals.mcp_probe` gives each server its own fresh BoxLite box with outbound network allowlisted to that one host, and speaks only `initialize` and `tools/list` (never a tool call, no credentials). **386 servers probed (333 hosts), 376 listed 7,920 tools. 72.6% of real descriptions are longer than the 160 characters Wellknown stores**, 1.9 million characters in all, confirming that index metadata cannot show what an agent reads. Our rules plus ML flagged 14 tools on 8 servers, 9 of them only in text past the cap; on manual review **all 14 were false positives** (0.18% of descriptions). Total box time 780 seconds, about $0.01. Method, numbers and limits: [evals/mcp_probe/RESULTS.md](evals/mcp_probe/RESULTS.md).
- **Routing:** Cancellation-Free Constrained SquareCB (arXiv:2611.21880v2), expected-cost overshoot 0.0 vs Primal-Dual 29.04 vs Static 82.5 (500 rounds, seed 7).
- **Tests:** 1,120 pytest passing.
- **Live sponsors:** the hosted demo runs every tool call in a fresh BoxLite microVM (`/health` reports `sandbox_backend: boxlite`). Sandcovery Cloud EC2 runs behind the same `SandboxRunner` (verified live: clean allows, canary exfil blocks) and is one setting away (`SANDBOX_BACKEND=sandcovery`). Wellknown stores each live receipt (it carries a `wellknown_receipt_id`); Wellknown checks the signature only once our public key is attached to our record.
- **Not yet live:** the Sigstore Rekor anchor check exists in `core/receipts.py`, but the live lookup is not wired, so every receipt reports `rekor_verified: false`.
- **Tier 2 checker fails closed:** when the LLM checker is enabled, any checker failure (3 s timeout, API error, malformed answer) pauses the call for human review with `RULE_LLM_CHECKER_UNAVAILABLE` instead of allowing it, so an otherwise clean call can pause.
- **License:** MIT, see [LICENSE](LICENSE).
- **Built by AI under human gates:** every direction call is in [DIRECTION_LOG.md](DIRECTION_LOG.md).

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

## Control Tower UI
The Mission Control UI lives in `ui/` (React 19, Vite, TypeScript, Tailwind v4, Recharts). Every panel reads live from the API.

Production build, served by FastAPI at `/`:
```bash
cd ui && npm install && npm run build     # writes ui/dist
cd .. && uvicorn api.main:app --port 8000 # open http://127.0.0.1:8000/
```
If `ui/dist/index.html` is absent, `/` returns 404 and the API still runs.

Development with hot reload:
```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000   # terminal 1
cd ui && npm run dev                                 # terminal 2, serves http://localhost:5173
```
The API allows CORS from `http://localhost:5173` and `http://127.0.0.1:5173` only. In dev builds the UI calls `http://127.0.0.1:8000` by default.

Admin token: admin-only actions (mode switch, queue decisions, eval runs) need `TRUSTGATE_ADMIN_TOKEN`. Enter it in the UI's token field; the browser keeps it in `sessionStorage` only, and production bundles start with the field blank. For local dev convenience you may set `VITE_DEMO_ADMIN_TOKEN` in `ui/.env.local`; the UI reads it only in dev builds, so production builds never include it. Do not commit `ui/.env.local`.

- **Unprotected vs TrustGate race:** `POST /api/v1/race` (public, rate limited) takes `{"mode": "canary_exfil"}` or `{"mode": "rug_pull"}`, runs one fixed task against EvilMCP twice (raw, then through TrustGate), and returns both tracks with telemetry.
- **Lethal Trifecta taint demo:** `POST /api/v1/taint/demo` (public, rate limited, no body) runs the stateful taint tracker over a three-step kill chain and returns each node's decision plus the final verdict.

## Deploy (Docker)

A multi-stage build compiles the Control Tower UI on Node 20, then serves the API and the built UI from one non-root Python 3.12 container on port 8000.

```bash
docker build -t trustgate-mcp .
docker run --rm -p 8000:8000 --env-file .env trustgate-mcp
```

- Secrets are injected at runtime only. `.env` never enters the image (see `.dockerignore`); every key arrives through `--env-file` or `-e`.
- `PORT` is honored (default `8000`), the container runs as user `appuser` (uid 10001), and its healthcheck polls `/health`.
- The audit chain and receipts live in `/app/var` (`TRUSTGATE_DATA_DIR`). Mount a volume to persist them across containers: `-v trustgate-var:/app/var`.
- Without `COMMANDCODE_API_KEY`, `POST /api/v1/agent/run` (the demo host agent card) runs a labeled `offline_replay` trace. With a key, it makes live Command Code tool calls; `LLM_CHECKER_ENABLED` gates the Tier 2 semantic checker and defaults to on only when a key is configured.

## Deploy & Cloud Migration (BoxLite Cloud / Sandcovery / Render / Fly.io)

The same image runs on any container host. All configuration comes from the environment; no `.env` is baked into the image.

| Variable | Purpose |
|---|---|
| `PORT` | Listen port. Default `8000`; empty, non-numeric, or out-of-range values fall back to `8000`. Render injects it; Fly.io expects `8000` via `--internal-port`. |
| `TRUSTGATE_DATA_DIR` | Audit chain and receipts directory. The image sets `/app/var`; outside the image it defaults to `<project>/var`. |
| `SANDBOX_BACKEND` | `local` (default), `sandcovery`, or `boxlite`. Case-insensitive and whitespace-tolerant. An unknown name is rejected with an error, never silently mapped to `local`. |
| `SANDCOVERY_API_KEY`, `SANDCOVERY_BASE_URL` | Required when `SANDBOX_BACKEND=sandcovery`. |
| `BOXLITE_API_KEY`, `BOXLITE_BASE_URL` | Required when `SANDBOX_BACKEND=boxlite`. |
| `TRUSTGATE_ADMIN_TOKEN` | Gates admin-only actions (mode switch, queue decisions, eval runs). Empty or the old `change-me-local-dev` placeholder rejects every admin call. |
| `COMMANDCODE_API_KEY` | Optional. Enables live Command Code calls and the Tier 2 LLM checker. |

**Remote backends fail closed.** A remote runner with a missing key or base URL never executes code and never auto-allows. Its run returns `backend not configured`, which the gateway maps to `pause_for_review` (`RULE_SANDBOX_ERROR`) for four-eyes review. Sandbox timeouts pause the same way (`RULE_SANDBOX_TIMEOUT`). Sandbox payloads carry no credentials; the BoxLite spec attaches them at the host egress proxy.

**Evals stay local.** `POST /api/v1/evals/run` replays the golden set on the `local` backend unless the body names another `sandbox_backend`, so a Sandcovery deployment never starts 120 cloud sandboxes from one click.

**Proxy headers.** The container starts uvicorn with `--proxy-headers --forwarded-allow-ips="*"` so per-client rate limits see the real viewer IP behind Render or Fly. Only expose the port behind a platform proxy that overwrites `X-Forwarded-For`.

**Persistence.** The audit chain and receipts live in `/app/var`; mount a persistent volume there on every platform or they reset on redeploy. Learned eval cases are written to `/app/evals/learned_cases.json`, which is outside `/app/var`; mount a second volume at `/app/evals` if they must survive redeploys.

**Render** (Docker web service): the repo ships a `render.yaml` Blueprint. In the dashboard choose New > Blueprint, pick this repo, and paste the secret values when prompted. Or set it up by hand:
- New Web Service from this repo, Runtime `Docker`, Health Check Path `/health`. Render injects `PORT`; the container already binds to it.
- Set the variables above in the dashboard as secret env vars, then add a persistent disk mounted at `/app/var` (disks require a paid instance type).

**Fly.io**:
```bash
fly launch --name trustgate-mcp --internal-port 8000 --no-deploy
fly volumes create trustgate_var --size 1 --region <region>
fly secrets set TRUSTGATE_ADMIN_TOKEN=<token> SANDBOX_BACKEND=boxlite BOXLITE_API_KEY=<key> BOXLITE_BASE_URL=<url>
fly deploy
```
Add this to the generated `fly.toml` so `/app/var` is backed by the volume. A Fly volume is pinned to one machine in one region, so keep the app to a single machine:
```toml
[mounts]
  source = "trustgate_var"
  destination = "/app/var"
```
