# COMPETITOR_TEARDOWN.md: TrustGate MCP vs Agent Stack 48 rivals

Built Dec 12, 2026, 15:00 to 15:30 EST. Read-only research: 16 rival teardowns by cheap workers (one per rival), one blind calibrator scoring TrustGate from public material only, then orchestrator cross-checks. No rival code or text was copied. Nothing here is an accusation; facts are what the pages, repos and demos showed at the time.

Tags: **VERIFIED** = orchestrator checked it directly. **PARTIAL** = worker reported it and the orchestrator checked part of it. **WORKER** = worker reported it with a concrete artifact, not re-checked by the orchestrator. UNVERIFIED claims were dropped from the conclusions.

## 1. Live snapshot (VERIFIED, `/live` embedded data, fetchedAt 2026-12-12T20:03Z)

- 1,159 participants, 380 teams, **51 submissions**, 16 drafts. Tracks: Tools & Toolkits 34, Specialized Agents 22, Human+Tech Week 17.
- Tech tags: Wellknown 17, Anthropic Claude 15, Sandcovery 15, Claude Code 13, Vercel 10, OpenAI 10, ..., BoxLite 3.
- New since the 50-submission snapshot: **Wi-Fi Incident Desk** (uncharted-rivals, Specialized Agents, OpenAI; outside our lane). The `/live` list caps at 50; the 51st was found on the event page submissions grid.
- TrustGate is not submitted yet.
- Community likes: TenderOS 3, Trust-aware Agent Gateway 2, six projects at 1 (GENIOS Guardian, SafeGuard UG, ChemStack, Ejemplar, Chartroom, IncidentLens).

Selection (cap 16): the 11 named rivals, plus RedactGate (trust lane, Wellknown and Sandcovery), Groundtruth (Wellknown, Sandcovery, BoxLite), ChemStack and AlibiTrace (Wellknown and Sandcovery), GENIOS Guardian (top votes, first of the six tied at 1 like). Dropped by the cap: SafeGuard UG (1 like, no sponsor tech, outside lane), Countercheck and Cognivern (trust-adjacent, no sponsor sandbox).

## 2. The single biggest finding: video length

Rubric Presentation level 2 literally says "presentation video is less than 3 min". Measured from each MP4 header (VERIFIED, all 16):

| Rival | Video | Market / revenue / roadmap / competitors in deck |
|---|---|---|
| TenderOS | **4:25** | all four (VERIFIED, read the PDF) |
| Trust-aware Agent Gateway | **4:01** | none (WORKER) |
| Sealbound | **3:29** | revenue model, why now, competitor table, next steps; no market size (VERIFIED, read the PDF) |
| GENIOS Guardian | 3:00 | none (WORKER) |
| Probation (Sihyeon Jeon) | 2:55 | evidence-based "why this shape" vs existing practice; no market or revenue (VERIFIED, read the PDF) |
| preflight-mcp | 2:41 | none |
| ChemStack | 2:39 | short future list only |
| Probation (Alafedoyinsola) | 2:30 | segments, pricing model, roadmap |
| RedactGate | 2:24 | one-line next step |
| AlibiTrace | 2:05 | none |
| Basanos | 1:59 | none |
| Horkos | 1:53 | none |
| MCP Jail | 1:43 | none |
| IncidentLens | 1:30 | 3-step roadmap |
| AskFirst | 1:18 | none |
| Groundtruth | 1:11 | business slide, no roadmap |

12 of 16 rivals sit in the "less than 3 min" band. Only TenderOS and Sealbound pair a 3 to 5 minute video with revenue and competitor content. A 4:00 to 4:45 TrustGate video with market, revenue, roadmap and a competitive slide out-presents 14 of the 16.

## 3. Ranking (estimated rubric scores, 1 to 5 each; A = Application of technology, P = Presentation, B = Business value, O = Originality)

Presentation is normalised: any video under 3:00 scores 2 regardless of the worker's view, because that is the rubric's literal text. Other scores are the worker's, adjusted where the orchestrator's checks disagreed.

| # | Project | A | P | B | O | Total /20 | Strongest prize fit |
|---|---|---|---|---|---|---|---|
| 1 | TenderOS | 4 | 4 (5 plausible) | 3 (4 plausible) | 4 | **15** | Human+Tech Week, Wellknown |
| 2 | Sealbound | 4 | 4 | 3 | 4 | **15** | Human+Tech Week, Wellknown |
| 3 | Trust-aware Agent Gateway | 4 | 3 | 2 | 4 | 13 | Wellknown (fixture only) |
| 4 | Probation (Sihyeon Jeon) | 4 | 2 | 3 | 4 | 13 | Wellknown, Sandcovery |
| 5 | Basanos | 4 | 2 | 3 | 4 | 13 | Sandcovery, Wellknown |
| 6 | RedactGate MCP | 4 | 2 | 3 | 4 | 13 | Wellknown |
| 7 | ChemStack | 4 | 2 | 3 | 4 | 13 | Wellknown, Sandcovery |
| 8 | Horkos | 4 | 2 | 3 | 4 | 13 | Wellknown, Human+Tech Week |
| 9 | Probation (Alafedoyinsola) | 4 | 2 | 3 | 4 | 13 | Wellknown |
| 10 | preflight-mcp | 4 | 2 | 3 | 3 | 12 | Wellknown, Sandcovery |
| 11 | MCP Jail | 4 | 2 | 3 | 3 | 12 | Sandcovery |
| 12 | AskFirst | 4 | 2 | 2 | 3 | 11 | Human+Tech Week |
| 13 | IncidentLens MCP | 4 | 2 | 2 | 3 | 11 | Human+Tech Week |
| 14 | Groundtruth | 2 (demo down) | 2 | 3 | 4 | 11 (13 if demo returns) | **BoxLite** |
| 15 | AlibiTrace | 3 | 2 | 3 | 3 | 11 | Human+Tech Week |
| 16 | GENIOS Guardian | 2 | 3 | 2 | 3 | 10 | none strong |
| | **TrustGate today (blind calibrator)** | 4 | 2 | 3 | 4 | **13** | BoxLite, Wellknown (moderate) |
| | TrustGate with a plain 4:30 video and deck, no business content (calibrator) | 4 | 3 | 3 | 4 | 14 | |
| | TrustGate with video, deck, market, revenue, roadmap, competitive slide (orchestrator estimate) | 4 to 5 | 4 to 5 | 4 | 4 | **16 to 18** | |

Reading: the technology column is flat (almost everyone is a 4). The race is decided on Presentation and Business value, exactly where TrustGate has nothing yet.

## 4. Top 5 threats, with evidence

1. **TenderOS** (Qasimali20/TenderOS). Beats us on Presentation and Business value today. Deck (VERIFIED) has market sizing with named sources (OECD, World Bank), how it earns (supplier subscription, authority licence), a competitor table against tender-alert services, proposal tools and e-procurement portals, and next steps. Video 4:25 (VERIFIED). Live public MCP at `/api/mcp` with real PPRA, World Bank and TED data (WORKER). Wellknown listing live (WORKER, 12/12 probes). 64 tests, 43 commits, no license (WORKER). Weakness: tags BoxLite but has **no BoxLite in README, Dockerfile, compose, backend deps or file tree** (VERIFIED), and extraction accuracy is stated as unmeasured. Not in our technical lane, but it is the polish bar.
2. **Sealbound** (cxiang519-gif/sealbound). Same Human+Tech story as our four-eyes queue, better told. Deck (VERIFIED) has revenue model (per sealed approval or per approver seat), why now, a named competitor table including two other event entries, honest limits and next steps. Video 3:29 (VERIFIED). Judge-playable attack bench with per-visitor sandbox, demo 200 (VERIFIED). Wellknown record live, 14/14 probes (VERIFIED). 80 tests, MIT, zero dependency (WORKER). No injection, SSRF or secret handling.
3. **Probation (Sihyeon Jeon)** (SihyeonJeon/probation). Best Wellknown and Sandcovery evidence in our lane. `records/survey.json` holds **435 sandbox trials** of indexed servers, 296 listed tools without credentials, 94 returned 401/403 (VERIFIED). Claimed Wellknown record `probation`, live, 17/17 probes (VERIFIED). The "key verifies receipts" claim did not hold on the public sheet (`key_unavailable`, WORKER). Video 2:55, deck has no market or revenue (VERIFIED), so Presentation 2.
4. **Basanos** (0xNexuz/basanos). The judge-playable bar in our lane: `/try.html` and `/verify.html` load in about 0.1 s and `/api/trial` reports `enabled: true` with hostile and honest test servers (VERIFIED). Four published Sandcovery-run receipts verify offline with Ed25519 (WORKER). In-browser receipt verification is therefore **not unique to us**. Video 1:59, no business content.
5. **RedactGate MCP** (ctmakc/redactgate). Reproducible numbers a judge can fetch: `/api/bench` returns the held-out 27-text results (masked recall 0.7865 core, 0.9663 airlock) matching the README (VERIFIED). One-click live agent run with and without the airlock (WORKER). Wellknown owner-verified record, live but 5/9 checks (VERIFIED). Repo was created 2026-06-20 and the team states the MCP layer was built on its existing open-source engine (VERIFIED). Video 2:24.

Watch list: **Groundtruth** is the only rival with real BoxLite depth (native SDK, per-run VM, app hosted on a BoxLite tunnel, WORKER), but its demo returned HTTP 403 `insufficient_balance` at 15:11 EST (VERIFIED). If they top up, they contest the BoxLite prize. **Trust-aware Agent Gateway** has a 4:01 video (VERIFIED) but no business content and a fixture-only Wellknown path.

## 5. Calibrator (blind) vs our self-assessment

| Criterion | Blind calibrator, today | Calibrator, plain video + deck | Our section 7 self-score | Gap the calibrator found |
|---|---|---|---|---|
| Application of technology | 4 | 4 | 4 to 5 (with video) | README promises more than the live site shows (below) |
| Presentation | 2 | 3 | at risk | no video, no deck |
| Business value | 3 | 3 | 2 to 3 | no pricing, customers, market size anywhere |
| Originality | 4 | 4 | 3 to 4 | taint chain and race read as distinctive |
| **Total** | **13** | **14** | | |

What a blind judge tripped on (each re-checked by the orchestrator):
- README line 6 and the diagram say receipts are "anchored in Sigstore Rekor"; a live receipt (`rcpt_5eaf8881...`) shows `rekor_verified: false` (VERIFIED). Overclaim; fixed in `6979d99` (README, SPEC and server card now say the anchor is not yet live).
- README said "1,076 pytest passing" while the suite had more tests (VERIFIED README text at the time). Fixed: the README now states the current passing count.
- No LICENSE file in the repo; GitHub reports `license: null` (VERIFIED). Most rivals ship MIT.
- `/api/v1/evals/latest` returns "no eval report available" while `/evals/history` shows rounds (VERIFIED). The in-app eval needs admin (calibrator saw 401).
- Two recent audit entries carry `RULE_LLM_CHECKER_UNAVAILABLE` (VERIFIED): a clean call paused because the enabled LLM checker failed (timeout, API error or malformed answer). Correct fail-closed behaviour, but it looks like a bug to a judge with no label.
- `/health` reports `sandbox_backend: boxlite` while the README leads with Sandcovery live (VERIFIED). Explain that both run behind `SANDBOX_BACKEND`, or show Sandcovery.
- Resolve returned five candidates all at `trust_score 0.0` (calibrator): the ranking looks decorative. Fixed after this teardown: resolve now reads each candidate's measured 30 day rate from its Wellknown status record.

What impressed the blind judge: the config scanner (real `GITHUB_TOKEN` finding, F grade), the race block with a valid Ed25519 receipt and an audit chain that verifies (`/api/v1/audit/verify` returned `valid: true`, 35 entries, VERIFIED), and the README's honest 11.8% unseen catch rate.

## 6. Wellknown standing (VERIFIED, `wellknown.network/api/v1/agents/<handle>/status`, 15:30 EST)

| Record | Status | Checks ok | p50 |
|---|---|---|---|
| **trustgate-mcp** (ours, owner verified) | **recently_observed** | **4 of 8 (50%)**, "4 recent checks failed", last ok 17:27Z | 613 ms |
| probation (Sihyeon Jeon) | live | 17 of 17 | 247 ms |
| chemstack | live | 20 of 20 | 138 ms |
| sealbound | live | 14 of 14 | 1,214 ms |
| groundtruth-2 | recently_observed | 24 of 25 | 114 ms |
| redactgate-mcp | live | 5 of 9 | 149 ms |

Our reliability fell from 67% to 50% since the audit. `robots.txt` on Render now serves `Allow: /` (VERIFIED), so the robots fix appears deployed, yet checks still fail; the root cause is not established. Our record declares only `http` and `openapi` endpoints; `/.well-known/agent-card.json` and `/mcp` return 404 (VERIFIED). Wellknown says its checks cover HTTP, A2A card and MCP initialize.

## 7. What survives as a TrustGate difference (after 16 teardowns)

Survives (no rival showed it; each worker's "TrustGate does better" list named it):
- Cross-call session taint tracking that blocks the outbound send (calibrator saw it live).
- Host-side secret vault with origin-bound credential injection, plus DNS-pinned SSRF blocking (preflight-mcp even ships with DNS rebinding protection off, WORKER).
- Global kill switch and a human reject that compiles a signed policy.
- Scale of adversarial evaluation: 120 golden cases at false clearance 0.0 plus a frozen unseen set, vs rival test counts of 8 to 326 and mostly self-defined harnesses.
- Security-lane entry with live BoxLite execution (the only other real BoxLite rival, Groundtruth, is a debugging agent).

No longer unique (drop "only we" wording):
- Signed receipts and in-browser verification: Basanos, Sealbound, AskFirst, Probation all sign; Basanos verifies in the browser.
- Wellknown use and claimed records: at least six rivals, most with better reliability than ours.
- "Both sandbox sponsors": Groundtruth also wires BoxLite and Sandcovery.
- Honest, reproducible numbers: RedactGate (bench endpoint), Probation (435-trial survey), IncidentLens (published results) all do this.
- Decoys or canaries: Basanos, Probation (Alafedoyinsola), MCP Jail.
- A to F grading: MCP Jail grades servers (ours grades configs).

Rivals beat us on: a keyless "try it" that works in under a minute (Basanos, Sealbound, RedactGate, Probation), Wellknown reliability, shipped video and deck, and a plain-language user story.

## 8. Per-rival notes

**TenderOS** (Clause & Code, 3 likes, Specialized + Tools + Human+Tech). Two-sided public-tender agents, citation-verified requirements, amendment propagation, people approve. Repo 43 commits, 64 tests, no license (WORKER). Demo personas without sign-up (WORKER). BoxLite tag with no BoxLite code (VERIFIED). Better than us: story, market, revenue, competitors, real data. We are better: security depth, test volume, real BoxLite.

**Sealbound** (NightOwls, Tools + Human+Tech). Approval sealed to the exact action and expected effect, replay and tamper rejection, independent post-check, one receipt. Live remote MCP (WORKER), attack bench (VERIFIED page 200), Wellknown live (VERIFIED). Better than us: pitch and business slide, live Wellknown signal on the approval card. We are better: content risk (injection, SSRF, taint), secrets, sandboxes, eval scale.

**Trust-aware Agent Gateway** (2 likes, Tools). Pre-flight checks for agent-to-agent delegation, hash-chained ledger, reproducible decision ids. Demo 200 (VERIFIED), no free-form input (WORKER). Repo created 2026-12-07, first commit 2026-12-07T14:01Z, rest Dec 12; no LICENSE file (VERIFIED). Tags DeepSeek R1, ElevenLabs, OpenAI with no references in code (WORKER). Better than us: 4:01 video, provenance labels. We are better: inspects payloads, executes in sandboxes, signed receipts.

**Probation (Sihyeon Jeon)** (Tools + Human+Tech). Trial in Sandcovery, person approves, later calls checked against the pinned tool list, recheck replays probes. 435-trial survey (VERIFIED), Wellknown live 17/17 (VERIFIED), 15 tests, MIT, 37 commits (WORKER). Better than us: real-world measured study, Wellknown and Sandcovery depth. We are better: runtime content defence, secrets, taint, eval scale.

**Basanos** (magnum inc, Tools + Human+Tech). Sandcovery detonation with planted fake secrets, allow/hold/block, PIN-gated human review, offline-verifiable receipts. try/verify pages and trial API live (VERIFIED). 51 tests, MIT, 30 commits on Dec 12 (WORKER). Better than us: keyless live trial, published verifiable receipts. We are better: runtime enforcement after adoption, egress and secrets, eval.

**RedactGate MCP** (INNOVA Agents, Tools + Human+Tech). PII airlock: agent sees placeholders, values restored on save, outbound guard, Wellknown destination vetting. Bench endpoint matches README (VERIFIED). AGPL, repo from June 2026 with Dec MCP work (VERIFIED dates). Better than us: one-click proof with a wire tap, reproducible bench. We are better: tool-call security breadth, receipts, review queue.

**ChemStack** (1 like, Tools + Human+Tech). Grounded chemistry and biology MCP with RDKit in Sandcovery. Wellknown live 20/20 (VERIFIED). 33 tests, MIT (WORKER). Better than us: zero-friction domain demo, Wellknown reliability. Not a security rival.

**Horkos** (Verdikt Labs, Tools + Human+Tech). Tool-description fingerprints, quarantine on change, shared registry. Registry live but its data is labelled demo (WORKER); the cross-team network effect is not yet real. 30 tests, MIT (WORKER). Better than us: shared-registry idea. We are better: everything at runtime.

**Probation (Alafedoyinsola)** (Tools). Pre-hire vetting with decoys, verdict, policy, receipt. Live demo on Render, three canned verdicts work (WORKER); `/api/health` shows `sandcovery: false`, so the live demo runs without the sandbox (WORKER). Deck has pricing and roadmap. 12 tests.

**preflight-mcp** (Tools). Deterministic firewall, Sandcovery dry run, Wellknown drift check, SHA-256 chain (unkeyed). 10 commits in about 2 hours, 8 tests (WORKER). Live health shows Wellknown and Sandcovery reachable (WORKER).

**MCP Jail** (PeppaPig, Tools). Third-party servers in Sandcovery with an egress jail and canaries, 16-server graded leaderboard. Demo is static (WORKER). 11 tests.

**AskFirst** (George Agbe, Tools). Consent gate with signed, hash-chained receipts. "50 attacks, 0 executed" reproduces from `npm run eval`, but proposals are hardcoded and sponsors are stubbed in the eval (WORKER). 31 tests, README still has placeholders, no LICENSE file (WORKER).

**IncidentLens MCP** (The Chains, 1 like, Tools). Read-only incident tools with server-minted evidence ids and a verifier. 66 tests, published 30-session results (WORKER). First commit 2026-12-09T06:37Z (VERIFIED). No sponsor tech.

**Groundtruth** (beyond-vibe, Specialized + Tools). Proof-carrying debugging agent; BoxLite VM per run, app on a BoxLite tunnel (WORKER). Demo 403 `insufficient_balance` (VERIFIED). Wellknown 24/25 (VERIFIED). 50 tests, no license (WORKER).

**AlibiTrace** (Specialized + Tools + Human+Tech). Forensic case board with citation checks. No tests; Wellknown and Sandcovery are manifest or env only (WORKER).

**GENIOS Guardian** (1 like, Tools). Factory digital twin. MCP calls in the demo are logging stubs; Streamlit demo behind a login redirect; no tests; repo history starts 2026-11-13 (WORKER).

## 9. Could not verify

- Video contents for every rival (no one watched them; only lengths are measured).
- Whether judges apply the "less than 3 min" clause literally.
- Rival live flows that create data (Basanos live trial, TenderOS persona entry, Sealbound approve and execute) were not triggered.
- Why our Wellknown checks fail now that `robots.txt` allows crawling.
- Rival claims about Sandcovery usage beyond their own receipts and logs.
