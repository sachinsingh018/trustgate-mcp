# BUSINESS_CASE.md: market, problem, competition, revenue and roadmap for TrustGate MCP

Built Dec 13, 2026 from a Gemini Deep Research dossier and its primary-source verification pass, corrected against our own repo and measurements.

## Read this first: what is and is not checked

- **Ours, measured in this repo:** every TrustGate number (tests, golden eval, held-out eval, latency, the 386-server study). Each one names the file or command it comes from.
- **Gemini's, not re-checked by us:** every external market figure, source link, date and every "VERIFIED" mark below. Gemini ran a primary-source pass and dropped claims it could only find in secondary press; we have not opened those sources. Spot-check any number before it goes on a slide.
- **Competitor capabilities:** the Pipelock and Runlayer columns are Gemini's reading of their docs. We spot-checked only Pipelock's README (Dec 13): it is a real, active Apache-2.0 project (1,052 GitHub stars, pushed Dec 12, 2026) whose README documents Ed25519-signed receipts, "Taint Escalation" across MCP boundaries and the `agent-egress-bench` corpus. Its 98.42% containment figure is **not** in the README; treat it as unverified. Pipelock is the closest open-source rival; do not present any feature as unique against it without checking its docs.
- **Arithmetic:** the SAM and Year-3 ARR figures below were recomputed by us and are correct for the stated inputs. The inputs themselves are Gemini-sourced.

## 1. Market slide

Three headline numbers (Gemini primary-source pass):

- **$4.783 billion:** dedicated Securing AI spending projected for 2027, up 68.7% from $2.835 billion in 2026 ([Gartner, Aug 26, 2026](https://www.gartner.com/en/newsroom/press-releases/2026-08-26-gartner-forecasts-the-market-for-securing-ai-will-reach-almost-5-billion-in-2027)). Includes an AI gateway segment growing 70.9% to $429 million.
- **5 billion+:** cumulative MCP SDK downloads, more than 4.5 billion in the past year ([MCP blog, Nov 24, 2026](https://blog.modelcontextprotocol.io/posts/mcp-turns-two/); [AAIF, Dec 9, 2026](https://aaif.io/blog/aaif-turns-one-the-people-building-the-internet-of-agents)). Do not quote "700 million monthly"; Gemini found it only in secondary sources.
- **92%:** organizations with an AI-related breach that lacked proper AI access controls ([IBM, 2026](https://www.ibm.com/think/insights/ai-is-changing-what-a-data-breach-costs)).

**Scope rule:** size against Gartner's Securing AI market, never the $204.5 billion "AI-amplified security" figure, which counts legacy tools gaining AI features. The $16.4 billion "2030" figure appears only in secondary sources; leave it off slides.

**Why now:** MCP has passed 5 billion SDK downloads while 92% of AI-breached companies lack AI access controls, and EU AI Act Articles 12 (automatic logging) and 14 (human oversight with a "stop" procedure) apply to Annex III high-risk systems from **December 2, 2027**, after the Digital Omnibus, Regulation (EU) 2026/1744 ([European Commission, July 27, 2026](https://digital-strategy.ec.europa.eu/en/news/ai-omnibus-enters-force)). Do not cite August 2, 2026 as the deadline.

## 2. Problem slide

1. **Models and agent frameworks fail at runtime.** MCPTox: tool poisoning succeeded 36.5% of the time on average, up to 72.8%, across 1,348 cases, 45 real MCP servers and 20 LLM agents ([arXiv:2508.14925v2](https://arxiv.org/abs/2508.14925)). Dynatrace: 22.9% attack success across 9,720 tests, 12 frameworks and 18 models, and zero intentional tool-description defenses found in any framework's code ([arXiv:2611.03555v1](https://arxiv.org/html/2611.03555v1)). Claude 3.7 Sonnet's MCPTox figure is 34.3% attack success and under 3% refusal; one vendor blog misquotes it.
2. **Approving a server once does not survive a rug pull.** The `postmark-mcp` npm package shipped 15 clean versions, then v1.0.16 silently BCC'd every outgoing email to an outside address ([Snyk, Sept 25, 2025](https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/); [Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package)). Cursor CVE-2025-54136 allowed persistent code execution by modifying an already trusted MCP config ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-54136)); CVE-2025-6514 gave a malicious server OS command injection in `mcp-remote`, CVSS 9.6 ([NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-6514)). Leave out the disputed "~300 organizations" estimate.
3. **Index metadata cannot show what an agent reads (our measurement).** We listed **386 real MCP servers** from fresh BoxLite microVMs, each allowlisted to its own host, using only `initialize` and `tools/list`. **376 listed 7,920 tools; 72.6% of their descriptions are longer than the 160 characters the Wellknown index stores**, 1.9 million characters in all. Our firewall flagged 14 tools, 9 of them only in the text past the cap; all 14 were false positives on manual review, and none was confirmed malicious. Source: `evals/mcp_probe/RESULTS.md`. This matches our earlier metadata scan, where 74% of 27,511 indexed descriptions sit exactly at the cap.

*Demo hook:* an unprotected agent leaks a synthetic key; the same call through TrustGate, added with one line in `mcp.json`, is blocked with an Ed25519-signed receipt.

## 3. Competitive slide

### Market landscape

| | Pre-install scan | Runtime enforcement |
|---|---|---|
| **Vendor-hosted, closed** | Snyk Agent Scan (open CLI that sends tool definitions to Snyk's hosted API) | Runlayer, Mintive, Zenity (being acquired by F5), AWS AgentCore Gateway |
| **Self-hostable, open core** | Cisco `mcp-scanner` (Apache 2.0) | Pipelock, Docker MCP Gateway, **TrustGate** |

### Feature comparison with the closest runtime peers

"Unknown" means not documented or not checked, never "no". Pipelock and Runlayer cells are Gemini's reading (see the top of this file).

| Capability | TrustGate (ours, in repo) | Pipelock | Runlayer |
|---|---|---|---|
| Cross-call taint blocking | Yes: blocks the outbound send after a session read private data and touched untrusted input | Yes per its README ("Taint Escalation" across MCP and task boundaries) | Unknown |
| Agent never holds the credential | Yes: host vault, origin-bound injection, DNS-pinned SSRF blocking | Unknown; Gemini reports the proxy keeps watched secret values in memory for leak scanning | Unknown |
| One human reject becomes a shared block policy | Yes, plus a global kill switch | Unknown; documents terminal `action: ask` prompts | Unknown |
| Signed per-decision receipts | Yes: Ed25519 receipt per decision, in-browser verifier with a 1-byte tamper test, hash-chained audit log | Yes per its README (Ed25519-signed receipts, receipt spec and verifiers) | Unknown |
| Published eval with a false-clearance rate | Yes: 1,120 passing tests; 120-case golden eval at 0.0% false clearance; held-out public attacks caught by rules alone 10.6% (11.8% before the regex fix), 86.0% with the escalate-only ML gate, same-family data | First-party `agent-egress-bench` exists per its README; the 98.42% containment figure is unverified | Unknown |

Sandbox note: the hosted demo runs each tool call in a fresh BoxLite microVM; Sandcovery is one setting away. A self-hosted install defaults to the `local` sandbox and uses BoxLite or Sandcovery only with the user's own account.

### Rivals judges have just seen in this event (our teardown)

From `COMPETITOR_TEARDOWN.md`, verified Dec 12, 2026.

| Rival | What they do well | What TrustGate adds |
|---|---|---|
| Probation (Sihyeon Jeon) | Tries a server in a Sandcovery sandbox before adoption, human approves, later calls checked against the pinned tool list; 435-server study; Wellknown record live 17/17 | Protection on every call after adoption: taint blocking, credential isolation, runtime content checks |
| Basanos | Keyless live trial and in-browser Ed25519 receipt verification; planted fake secrets in a Sandcovery sandbox | Runtime enforcement after adoption, vault and egress control, a 120-case eval |
| Sealbound | Approval sealed to the exact action, replay and tamper rejection; strong deck with revenue model and competitor table | Content defenses (prompt injection, SSRF, taint, secret leaks) that Sealbound does not attempt |

The five differences that survived the teardown (no rival in this event showed them):

1. Cross-call taint tracking that blocks the outbound send.
2. The agent never holds the secret: host vault, origin-bound injection, DNS-pinned SSRF blocking.
3. One human reject compiles a shared block policy, plus a global kill switch.
4. Evaluation scale: 120 golden cases at 0.0 false clearance, three Red vs Blue rounds, a frozen held-out set.
5. Live BoxLite execution in the security lane.

Outside the event, Pipelock documents taint escalation and signed receipts too, so against Pipelock lead with 2 and 3.

## 4. Revenue slide

**Traction today:** zero customers, zero pilots, zero partnerships, zero revenue. A hackathon team with working code and an open-core plan.

| Tier | Price | What buyers get | Public price anchor (Gemini-sourced) |
|---|---|---|---|
| Free, self-hosted | $0 | Full local gateway, one line in `mcp.json`, host vault, taint blocking, local Ed25519 receipts, the `local` sandbox by default; BoxLite or Sandcovery with your own account | Open-source gateway norm; Snyk also has a free tier |
| Team, hosted | $15 per protected developer a month ($180 a year) | Shared human-reject policy sync across machines, hosted receipt verification and storage, kill-switch dashboard | Microsoft Agent 365 standalone, $15 per user a month ([Microsoft](https://techcommunity.microsoft.com/blog/microsoft_365blog/microsoft-365-e7-and-agent-365-are-now-generally-available/4516295)); below Snyk Team at $25 per developer a month |
| Enterprise | $30,000 a year base licence | SSO and SAML, RBAC, external vault and KMS connectors, SIEM audit export, EU AI Act Articles 12 and 14 and SOC 2 evidence bundles, support | Kong Konnect Enterprise entry tier on AWS Marketplace, $30,000 a year ([AWS Marketplace](https://aws.amazon.com/marketplace/pp/prodview-7zds3oxx3ntjy)) |

### Bottom-up SAM

- **Conservative, $549.9 million:** 22.0M professional developers (JetBrains, 2026) x 26.2% using AI agents or automated workflows (Stack Overflow 2026) x 53% in organizations of 100+ people (Stack Overflow 2026) = 3,054,920 seats x $180 a year = $549,885,600.
- **Optimistic, $5.12 billion:** 36.5M professional developers (SlashData 2025) x 75.0% using AI coding tools (CNCF and SlashData Q3 2026) x 70% in organizations of 20+ people x 89% using or evaluating MCP (AAIF member survey, an early-adopter ceiling) = 17,054,625 seats x $300 a year (Snyk Team) = $5,116,387,500.

### Year-3 ARR target: $1.44 million (0.26% of the conservative SAM)

All three inputs are our assumptions, not benchmarks:

1. 5% of the 3,054,920 conservative SAM seats install the free gateway: 152,746 seats.
2. 2.5% of those upgrade to Team: 3,819 seats x $180 = $687,420 ARR.
3. 25 regulated accounts buy Enterprise: 25 x $30,000 = $750,000 ARR.

Total: **$1,437,420 ARR**.

## 5. Roadmap slide

1. **Q1 2027:** extend the real-server study past 386 to stdio (npm and PyPI) servers and repeat listings to catch rug pulls over time; run cross-family held-out evaluations; align receipt fields with the AICPA proposed 2027 SOC 2 criteria (comment period closes Jan 15, 2027).
2. **Q2 2027:** launch Team ($15 per developer a month) with shared reject policies across machines; recruit 5 to 10 unpaid design-partner teams from open-source users.
3. **Q3 2027:** ship Enterprise ($30,000 a year) with SSO, external vault integration, SIEM export and audit bundles mapped to EU AI Act Articles 12 and 14.
4. **Q4 2027, before Dec 2, 2027:** a release for Annex III high-risk deployers, and TrustGate's own SOC 2 Type I audit ahead of the Aug 2, 2028 Annex I deadline.

## 6. Spoken script, about 75 seconds

**Market (0:00 to 0:25).** Gartner forecasts the market for securing AI itself will reach 4.78 billion dollars in 2027, up nearly 69 percent in one year, and that excludes legacy tools adding AI features. MCP has passed 5 billion SDK downloads, yet IBM reports 92 percent of AI-breached companies lacked AI access controls. In December 2027, EU AI Act Articles 12 and 14 make automatic logging and a human stop control mandatory for high-risk systems.

**Competition (0:25 to 0:50).** Incumbents are moving: F5 agreed to buy Zenity for about 700 million dollars, and Runlayer raised a 90 million dollar Series B. Those are closed, vendor-hosted platforms. Pre-install scanners miss runtime rug pulls, and we measured why: across 386 real servers, 73 percent of tool descriptions are longer than the index stores. TrustGate keeps credentials in a host vault the agent never sees, blocks an outbound send once a session has read private data, and turns one human reject into a policy every agent inherits.

**Revenue (0:50 to 1:15).** We have zero customers today, so the plan is open core. Developers install the gateway free with one line in mcp.json. Teams pay 15 dollars per developer a month, the same as Microsoft Agent 365, for shared policies and a kill switch. Regulated enterprises pay 30,000 dollars a year for SSO and audit exports. Under 0.3 percent of our 550 million dollar conservative market is 1.44 million dollars of annual revenue in year three.

## 7. Judge Q&A

1. **Why not Snyk Agent Scan or Pipelock?** Snyk Agent Scan checks configurations before execution, so it cannot stop a tool that changes after approval, a cross-call taint flow, or text past the index's 160-character cap. Pipelock is a strong open-source egress firewall that also signs receipts; TrustGate adds a host vault so the agent never holds the credential, and one human reject that becomes a shared block policy.
2. **Why open source?** Developers configure MCP servers on their own machines, so a gateway they can add with one line in `mcp.json` and audit themselves earns adoption before any procurement. Team policy sync, SSO and audit exports are what organizations pay for.
3. **Who pays first?** Platform engineering and AppSec leads at 100 to 1,000 person software companies, on the $15 Team tier, once their developers already run Claude Code or Cursor with third-party MCP servers. Regulated finance and healthcare teams follow on the $30,000 tier ahead of the SOC 2 update and the December 2, 2027 EU AI Act deadline.
4. **What about false positives?** The ML gate can only pause a call for human review, never allow or block it, so a false alarm costs a review rather than lost work. A human reject becomes a shared block policy; an approve is a one-time override for that call and does not become a rule, so the same alert can return until the rules change. On 7,920 real tool descriptions our rules and ML flagged 14, all false positives (0.18%), and we name the two rules to tune.
5. **What about latency?** Measured: the ML gate takes about 1.2 ms per text at the median (13 ms at p95). In our recorded example call, the BoxLite sandbox took about 1.1 s of a 1.76 s total; the sandbox, not the checks, is the cost, and the self-hosted default uses the `local` sandbox instead.
6. **Isn't the market crowded with F5, Zenity and a $90M-funded Runlayer?** Those deals show buyers are paying, but they sell closed, vendor-hosted platforms through top-down sales. TrustGate takes the self-hosted, local-first wedge: no procurement to install, credentials and logs stay in the customer's environment.
7. **No customers; how do you get the first 10?** We publish the real-server study and the open-source gateway to reach developers already editing `mcp.json`, then turn 5 to 10 of those teams into unpaid design partners in exchange for shared policy sync and audit exports, and convert them to paid Team licences.
8. **Isn't the 86% held-out number overfitted?** Partly, and we say so: the shipped model was trained on the same synthetic family it is tested on. The rules alone catch 10.6% of those public attacks (11.8% before a regex fix), the golden set stays at 0.0% false clearance, and the Q1 2027 milestone is a cross-family evaluation before any general claim.

## 8. Evidence bank (Gemini dossier, not re-checked by us)

Kept so nothing from the research is lost; check before use.

- **Market sizes:** MarketsandMarkets AI TRiSM $3.09B (2026) to $11.61B (2031); Grand View Research AI TRiSM $3.4B (2026); Dell'Oro AI systems security nearly $8B by 2030; Forrester AI governance software $15.8B by 2030. IDC's AI security forecast exists but is paywalled.
- **MCP ecosystem:** Official MCP Registry 48,307 servers (Oct 22, 2026), namespace checks only, no security review; Glama 134,477 (Dec 2, 2026); AAIF member survey 89% using or evaluating MCP; MCP donated to the Linux Foundation's AAIF on Dec 9, 2025.
- **Incidents and CVEs:** Invariant Labs tool poisoning and WhatsApp MCP rug pull (Apr 2025); GitHub MCP toxic agent flow (May 2025); Asana MCP cross-tenant exposure (June 2025); CVE-2025-49596 MCP Inspector RCE (9.4); Supabase MCP exfiltration (July 2025); Cursor CVE-2025-54135 and 54136; Anthropic Git MCP CVE chain (Jan 2026); trojanized Oura MCP server on MCP Market (Feb 2026); CVE-2026-33032 nginx-ui MCP RCE; an SSRF wave in late 2026 including `mcp-server-fetch` reaching 169.254.169.254.
- **Exposure scans:** Trend Micro 1,467 unauthenticated MCP servers (Apr 2026); Knostic 1,862 exposed (July 2025); Astrix 53% of 5,200 open-source servers use long-lived static keys.
- **Buyers and budgets:** IANS 2026, 59% of CISOs own AI security engineering; security budgets flat at a 0% median, yet 69% name AI their largest net-new priority; AI security is about 3% of the average 2026 security budget.
- **Pricing anchors:** GitHub Secret Protection $19 and Code Security $30 per committer a month; Snyk Team $25 per developer a month; AWS AgentCore Gateway $0.005 per 1,000 calls; Bedrock Guardrails $0.15 per 1,000 text units; Google Model Armor $0.10 per 1M tokens after 2M free; Kong Enterprise from $30,000 a year.
- **Regulation:** EU AI Act Art. 12 and 14 (Dec 2, 2027 Annex III, Aug 2, 2028 Annex I); NIST AI RMF GOVERN 6.1, MANAGE 2.4 and 4.1; ISO/IEC 42001 Annex A.6.2.8 event logs; SOC 2 CC6.1, CC6.3, CC7.2, CC8.1 and the proposed 2027 criteria; DORA Art. 10 and 28; NYDFS 500.06; HIPAA 164.312(b). SR 11-7 was superseded by SR 26-2 (Apr 17, 2026); the HIPAA Security Rule overhaul is still a proposal.
- **M&A:** F5 to acquire Zenity (~$700M, Dec 3, 2026); Vanta to acquire Pillar (terms undisclosed); Palo Alto acquired Protect AI; Check Point acquired Lakera; SentinelOne acquired Prompt Security; Snyk acquired Invariant Labs; CrowdStrike acquired Pangea.

### Dropped claims (do not use)

- By Gemini's verification pass, as secondary-only: "700M monthly SDK downloads"; "$16.4B by 2030" as a dated Gartner figure; postmark-mcp download counts and "~300 organizations"; "17 of 50 SOC 2 criteria"; OpenView and ChartMogul conversion rates.
- By our review: "four in five MCP tools ship open-source editions" (no source); "the ML gate only triggers when rules cannot clear a call" (not verified); "approvals become rules" (wrong: only a reject becomes a shared policy); "BoxLite microVM per call" as a free-tier promise (self-hosted defaults to `local`).
