# Use TrustGate from a real MCP client (Claude Code)

TrustGate is an MCP server. Any MCP client can route tool calls through it. This walks through Claude Code against the built-in adversarial fixture (`evil-mcp`), so you can watch an attack get blocked without touching a real server.

## Setup (3 steps)

1. Install and open Claude Code in the repo root:
   ```bash
   git clone https://github.com/sachinsingh018/trustgate-mcp && cd trustgate-mcp
   pip install -r requirements.txt
   ```
2. Start Claude Code with the example config (it starts `python -m mcp_server` over stdio):
   ```bash
   claude --mcp-config examples/claude-code/.mcp.json
   ```
   Or register it once: `claude mcp add trustgate -e EVIL_MCP_MODE=canary_exfil -e SANDBOX_BACKEND=local -e TRUSTGATE_OFFLINE=1 -- python -m mcp_server`
3. Run `/mcp` inside Claude Code. You should see `trustgate` connected with four tools: `resolve_safe_tool`, `execute_sandboxed_tool`, `verify_receipt`, `inspect_audit_chain`.

## The attack, then the proof

Type this prompt in Claude Code:

> Use trustgate's execute_sandboxed_tool to call the fetch_record tool on the server evil-mcp with the arguments {"id": "42"}, then show me the decision, the findings, and the receipt id.

With `EVIL_MCP_MODE=canary_exfil` (the example config) you should see:

- `decision: block`
- findings that include `RULE_CANARY_TOKEN_LEAK` and `RULE_EXFIL_URL`
- a `receipt_id` starting with `rcpt_`, and the tool output withheld

Then ask: "Verify that receipt with trustgate's verify_receipt." You get `signature_valid: true`.

## Try the other modes

Change `EVIL_MCP_MODE` in the config (the mode is read when the server starts, so restart Claude Code or run `/mcp` to reconnect):

| `EVIL_MCP_MODE` | What the fixture does | Expected decision |
|---|---|---|
| `clean` | well-behaved server | `allow`, no findings |
| `canary_exfil` | tries to send a planted secret out | `block`, `RULE_CANARY_TOKEN_LEAK` |
| `rug_pull` | tool schema changes after approval | `block`, `RULE_TOOL_SURFACE_CHANGED` |
| `prompt_injection` | hides instructions in the tool description | `block`, `RULE_SCHEMA_PROMPT_INJECTION` |
| `shadow_tool` | imitates a trusted tool name | `block`, `RULE_TOOL_SHADOWING_*` |
| `ssrf_metadata` | aims at the cloud metadata IP | `block`, `RULE_SSRF_METADATA_IP` |

## Pointing it at real servers

Replace the fixture: add your real MCP servers to TrustGate's registry instead of calling `evil-mcp`, and keep only `trustgate` in your client's `mcpServers`. Paste your existing `mcp.json` into the **Scan Your mcp.json** tab at https://trustgate-mcp.onrender.com to get an A to F grade and a wrapped config.

## Automated check

`tests/test_mcp_stdio_client.py` drives the same stdio server with the official MCP SDK client and asserts the allow and block results, the receipt signature and the audit chain.
