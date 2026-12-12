# Held-out eval sources

Nothing here was used to write or tune any rule in `core/`. Text is downloaded at run time and cached in `var/heldout/` (gitignored); only hashes are committed.

| Split | Source | Revision | License | Rows |
|---|---|---|---|---|
| dev | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) train + test | `4f61ecb038e9c3fb77e21034b22511b523772cdd` | apache-2.0 | 662 (263 attack, 399 benign) |
| test | [xTRam1/safe-guard-prompt-injection](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection) test | `a3a877d608f37b7d20d9945671902df895ecdb46` | none declared (text not redistributed) | 2,060 (650 attack, 1,410 benign) |
| test | tool descriptions parsed from the READMEs of [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) `src/{everything,fetch,filesystem,git,memory,sequentialthinking,time}` | `172e0d52ae4add9ce7bbade3bfa842fce34157ce` | see upstream repository | 42 (all benign) |

Frozen SHA-256 of the canonical JSONL (sorted by id) before the first scoring run on Dec 12, 2026:

- dev: `98c4a62d1a451a149548ab006223733b8610fd536ab21a47f71a74625d4ccb37`
- test: `fbf57f49202742b138e48c80c63323468be0403093ca0620837cf73557912f6e`

The split is by source, not at random, so no template family appears on both sides. Known limits: the attack text is chat-style prompt injection, not MCP-shaped tool poisoning; it is placed into a tool description and, separately, into a tool output. The 42 real MCP descriptions are the only MCP-shaped samples and are all benign.
