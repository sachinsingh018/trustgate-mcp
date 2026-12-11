# WATCHDOG.md: Advisor Review Checklist

Flag immediately as a `blocker` or `concern` if any diff introduces:
1. Raw secrets, API keys, or `wk_live_` tokens in code, tests, logs, or sandbox subprocess environments.
2. Any fail-open branch (allowing tool execution on timeout, parse error, missing Wellknown response, or exception).
3. Hardcoded Windows paths (`C:\...`) or OS-specific calls outside an adapter.
4. Missing SSRF IP validation (RFC1918, loopback, link-local, `169.254.169.254`) before outbound HTTP/DNS fetches.
5. Unvalidated external JSON or dynamic `eval`/`exec` on untrusted tool schemas or outputs.
6. Unverified or mutable audit entries (breaks SHA-256 chain) or skipped Ed25519 signature checks.
7. Out-of-scope bloat or edits outside assigned lane folders.
