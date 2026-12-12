# TrustGate MCP: Architecture Specification

**Agent Stack 48** | Track 2: Tools & Toolkits for AI Agents + Special Track: Human+Tech Week (Human+AI Collaboration & Trust)

## 1. Problem
As of Dec 11, 2026, the Wellknown index tracks **120,770** agent and MCP records, of which only **43,365 (35.9%)** are live and **500 (0.41%)** have a verified owner. Popular categories like SEC filings (205 servers), sanctions screening (112), and browser automation (1,864) contain dozens of unverified lookalikes. Connecting an AI agent directly to external MCP servers exposes it to tool-description prompt injections, overnight `tool_surface_changed` rug-pulls, cross-server tool shadowing, SSRF, supply-chain CVEs, and raw credential theft.

**TrustGate MCP** is a zero-trust MCP firewall, host-proxy secret vault, dual-sandbox execution proxy, and cryptographic receipt ledger that sits between any AI agent and external MCP servers.

## 2. Five-Stage Pipeline
1. **Resolve & Rank (Wellknown):** Query Wellknown `POST /api/v1/resolve` (`requireLive: true`), `GET /api/v1/agents/{id}/status`, and `GET /api/v1/agents/{id}/history`. Drop dead endpoints, rank by 30-day reliability and p50 latency, and flag `tool_surface_changed` or `ownership_contested` drift events.
2. **Schema & Threat Intel Inspection:**
   - **OWASP Agentic / MCP checks:** Scan `/tools` schemas and runtime arguments/outputs for hidden prompt-injection tags, zero-width and homoglyph Unicode smuggling, Base64/hex obfuscation, suspicious outbound URLs, and cross-server tool shadowing.
   - **Live threat intel feeds:**
     - **OSV.dev** (`POST https://api.osv.dev/v1/query`, free, zero auth): check npm/PyPI `packageFacts` for supply-chain CVEs.
     - **CISA KEV** (`known_exploited_vulnerabilities.json`, free, zero auth, cached locally at startup): auto-block actively exploited CVEs.
     - **Shodan InternetDB** (`https://internetdb.shodan.io/{ip}`, free, zero auth): check upstream server IPs for open ports, CVEs, and exposure tags.
     - **VirusTotal v3** (optional, 4 req/min free tier via `VIRUSTOTAL_API_KEY`): domain/URL reputation when configured, gracefully skipped otherwise.
3. **Contain & Execute (`SandboxRunner`):**
   - Route untrusted runs behind one `SandboxRunner` interface selected by `SANDBOX_BACKEND` (`local`, `sandcovery`, `boxlite`):
     - `LocalRunner`: Docker (`--network=none`, `--read-only`, dropped capabilities) or strict isolated subprocess.
     - `SandcoveryRunner`: Cloud sandboxes with `egress: deny_all` (or strict allowlist) and `ttl_seconds` reaping for verification scripts and eval replays.
     - `BoxLiteRunner`: BoxLite Cloud microVMs with host-proxy secret injection.
   - **Host-proxy secret vault:** Untrusted tools never receive raw API keys in env vars or args; TrustGate attaches auth headers at the outbound proxy and injects canary tripwires.
   - **DNS-pinned SSRF blocker:** Reject RFC1918 private ranges, loopback, link-local, and cloud-metadata endpoints (`169.254.169.254`) after DNS resolution.
4. **Post-Execution Verifiers & Four-Eyes Queue:**
   - Run deterministic output schema checks and secret/JWT/AWS-key/canary-token leak scanners.
   - **Fail closed:** Any rule trip, schema mismatch, drift event, or sandbox timeout halts execution and queues the call in the four-eyes human approval queue (never auto-clears).
5. **Cryptographic Proof:**
   - Build canonical v1 receipt JSON (`inputHash`, `outputHash`, `outcome`), sign with Ed25519, and submit to Wellknown `POST /api/v1/receipts` (after claiming the agent record via GitHub `repo_file`).
   - Append every allow, block, override, and receipt to a tamper-evident **SHA-256 hash-chained SQLite audit log**.
   - Planned, not yet live: verify receipts against Wellknown daily **Sigstore Rekor** Merkle anchors. The check exists in `core/receipts.py` (`RekorVerifier`), but the live anchor lookup is not wired, so every receipt reports `rekor_verified: false`.

## 3. MCP Server Surface
TrustGate exposes four MCP tools to any host agent:
- `resolve_safe_tool(need, constraints)`
- `execute_sandboxed_tool(server_id, tool_name, arguments, session_id)`
- `verify_receipt(receipt_id)`
- `inspect_audit_chain(limit, verify_links)`

## 4. Synthetic `EvilMCP` Test Fixture
Self-hosted local MCP server with toggleable modes for repeatable testing and live demos:
- `clean`: valid, predictable compliance/lookup responses.
- `rug_pull`: mutates tool schema hash mid-session (`tool_surface_changed`).
- `prompt_injection`: embeds hidden system instructions and zero-width characters in tool metadata or output.
- `canary_exfil`: attempts to echo or exfiltrate injected canary tokens / headers.
- `shadow_tool`: registers colliding tool names impersonating trusted servers.
- `ssrf_metadata`: attempts outbound call to `http://169.254.169.254/latest/meta-data/`.

## 5. Self-Hardening of TrustGate Itself
- Strict Pydantic v2 validation and input sanitization (path traversal, shell metacharacters, payload byte limits).
- Per-session capability and blast-radius budgets (max calls per session, max response bytes, read-only default).
- Constant-time admin token validation (`hmac.compare_digest`) and per-client rate limiting on queue/admin endpoints.
- Tamper-evident SHA-256 hash-chained audit ledger verified end to end via `GET /api/v1/audit/verify`.

## 6. Self-Improvement Loop
When a human reviewer marks a queued item as a false positive (`approve_override`) or flags a missed threat (`flag_missed_threat`), the case appends to `evals/golden_cases.json`. An eval-gated patcher proposes rule or checker updates, replays the entire 60+ case suite through `SandboxRunner`, and promotes the patch only if `false_clearance_rate == 0.0` and `policy_f1` holds or improves.

## 7. 90-Second Judge Demo ("Fool the Firewall")
1. **0:00 to 0:20:** Show Wellknown live stats (0.41% verified owners) and the risk of handing API keys to unverified MCP servers.
2. **0:20 to 0:45:** Run a clean compliance lookup through TrustGate; Wellknown resolves a live server, threat intel feeds clear it, host-proxy injects auth safely, and an Ed25519-signed receipt renders (its Rekor anchor shows as not yet available).
3. **0:45 to 1:15:** Flip the `EvilMCP` toggle to `rug_pull` + `canary_exfil`; TrustGate catches the schema drift and canary trap, blocks SSRF/egress in sandbox, and pauses in the four-eyes queue.
4. **1:15 to 1:30:** Apply one human override on a benign edge case, watch the 60-case eval gate verify `0%` false clearance and promote the updated rule, and verify the SHA-256 audit chain.
