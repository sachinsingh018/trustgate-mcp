# Hard Rules (read by every omp subagent)
1. Zero human-written code; log major prompt/architecture shifts in `DIRECTION_LOG.md`.
2. Fail closed always: any verifier error, timeout, or anomaly pauses for four-eyes human review, never auto-clears.
3. Zero raw secrets in sandboxed tool envs or args; always use host-proxy header injection.
4. Always enforce DNS-pinned SSRF IP blocking (`169.254.169.254`, RFC1918, loopback) and strict Pydantic v2 schemas.
5. Keep all execution behind `SandboxRunner` (`SANDBOX_BACKEND`); zero hardcoded Windows paths.
6. Never commit `.env` or real API keys; never run `/autoresearch` or `git reset --hard`.
7. Never merge unless `pytest` passes and `false_clearance_rate == 0.0` on `evals/golden_cases.json`.
8. Keep docs and UI free of em dashes.
