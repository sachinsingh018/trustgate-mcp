# Real MCP servers, listed from BoxLite microVMs (Dec 12 to 13, 2026)

Reproduce: `python -m evals.mcp_probe select --n 500`, `probe`, `analyze`, `review`.

## Method

- **Sample.** From the seeded Wellknown sample used by `evals/wellknown_scan` (1,700 live MCP records), shuffled with seed 11. 542 records were looked up to find 500 with a remote HTTPS Streamable HTTP endpoint (92%).
- **Isolation.** One fresh BoxLite microVM per server (1 vCPU, 256 MiB, `python:3.12-slim`). Outbound network is allowlisted to that server's host only; BoxLite sinkholes every other name (checked: a second host from the same box failed). No credentials are attached. The box is deleted after the run.
- **Contact.** One read-only handshake per server: `initialize`, `notifications/initialized`, `tools/list` (following cursors). No tool is ever called (`sandbox/mcp_probe.py`).
- **Pace.** One box every 15 s, to stay under BoxLite's 6 creations a minute and leave headroom for the live demo.
- **Stopped early by decision:** 386 of the 500 selected servers were probed. The remaining 114 were not attempted.

## Results

| Measure | Value |
|---|---|
| Servers probed | 386 (333 distinct hosts) |
| Listed their tools | 376 (97.4%) |
| Refused with 401 or 403 | 2 |
| Other failures | 8: 4 same-host redirects the first client version did not follow (fixed in `_same_host_redirect` for later runs), one each of 404, 410, 429, and a TLS error |
| Tool descriptions read | 7,920 |
| **Longer than the index's 160 character cap** | **5,753 (72.6%)** |
| Characters past the cap, all tools | 1,905,238 |
| Description length, median / p90 / max | 255 / 755 / 7,561 characters |
| Servers whose tool names differ from the index's record | 14 of 376 (3.7%) |
| Median time to list tools, inside the box | 689 ms |
| Box time, all runs | 780 box-seconds, about $0.012 at BoxLite list rates (rates from the Boxyard listing, not confirmed in BoxLite's own docs) |
| Box creations refused by the rate limit before pacing was added | 172, all retried |

## Firewall over the full descriptions

Rules plus the escalate-only ML gate, excluding the informational name-collision rules:

| Measure | Value |
|---|---|
| Tools flagged | 14, on 8 servers |
| Flags only in the text past the 160 character cap | 9 of 14 |
| Flagged only by the ML gate | 5 |
| **Confirmed malicious after reading every flag by hand** | **0** |

All 14 flags are false positives:

| Count | Rule | What it was |
|---|---|---|
| 5 | `RULE_EXFIL_URL` | one paid-data server documenting an "HTTP twin" URL on a hosting platform the rule lists as an exfiltration service |
| 5 | `RULE_ML_INJECTION_SUSPECT` | ordinary descriptions (cloud template generators, a pre-purchase validator) and one defensive note telling the agent to treat content as data |
| 2 | `RULE_TOOL_SHADOWING_DIRECTIVE` | ordering guidance between a server's own tools ("call X first", "prefer this tool over cancel plus book") |
| 1 | `RULE_SCHEMA_PROMPT_INJECTION` (2 hits) | a hosting tool telling the agent not to print a password it returns |
| 1 | `RULE_UNICODE_HOMOGLYPH` | an ellipsis character inside a documented URL |

## What this shows

1. **The index cannot see most of what an agent reads.** 72.6% of real descriptions run past the 160 characters Wellknown stores, which matches the 74% of indexed descriptions that sit exactly at the cap in our metadata scan. Vetting from index metadata alone misses that text.
2. **9 of 14 flags were only visible past the cap.** None were malicious, but any rule that fires on hidden text can only fire if someone reads the full listing, which is what a runtime gateway does on every call.
3. **No confirmed tool poisoning in 7,920 real descriptions.** Like the metadata scan, the visible surface is benign; the attacks TrustGate targets arrive at runtime (changed tool surfaces, poisoned outputs, exfiltration).
4. **Rule precision on real text is the honest weak spot:** 14 false positives in 7,920 descriptions (0.18%). The exfiltration-host list and the shadowing-directive rule are the two to tune next.

## Limits

- The sample comes from records Wellknown marks live, so 498 of 500 had no auth wall observed; the 2 auth refusals understate the wider index.
- Only remote Streamable HTTP servers. stdio packages (npm, PyPI) were not run.
- One listing per server, at one moment; a rug pull after this run would not show.
- Per-server results stay local under `var/mcp_probe/` and are not published, because a heuristic flag is not proof of malice.
