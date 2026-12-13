# SUBMISSION_AUDIT.md: criteria, rules, competition, judges, and our gaps

Purpose: one place for a fresh session (omp or Claude) to audit whether TrustGate MCP meets every Agent Stack 48 criterion, how it compares to the other teams, and how to impress the judges. Everything marked VERIFIED was read from the official pages on Dec 12, 2026. Everything marked INFERENCE is a judgement call and must be checked before relying on it.

Do not edit code from this file's findings without the director's OK. Standing rules still apply (`AGENTS.md`, `.omp/RULES.md`, `OMP_HANDOFF.md`): fail closed, never touch `evals/golden_cases.json`, no em dashes, no push without asking, code freeze Sun Dec 13 06:00 EST.

## 0. How this file was built, and why a bare URL will not work for an agent

The event pages are rendered by JavaScript. A plain fetch of `https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon` returns about 830 characters of visible text; the real content sits inside the page's `self.__next_f.push(...)` script chunks (about 420 KB). An agent that only reads rendered text, or that cannot run scripts, sees almost nothing and may invent the rest. Sources used, all VERIFIED reachable:

- Event page: https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon
- Live dashboard (counts, tech tags, submissions list): https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon/live
- Rule book: https://lablab.build/hackathon-rules
- Guidelines article: https://lablab.build/ai-articles/hackathon-guidelines (not yet read in detail: read it)

Re-pull before submitting (numbers and competitors change hourly). Section 9 has a script. A browser tool that renders JavaScript (Antigravity's browser, Claude in Chrome) also works.

## 1. Deadline and build window (VERIFIED)

- Build window: Dec 11 17:00 CET to Dec 13 17:00 CET. In EST that is Dec 11 11:00 AM to **Dec 13 11:00 AM EST**. (The banner elsewhere said 10:00 AM EST; the event page says 17:00 CET. Treat 11:00 AM EST as the line and 09:30 AM EST as our target.)
- Rule book: submissions close at the deadline plus a **five minute grace period**. A technical problem must be reported to the organizers BEFORE the deadline; only they can extend it.
- "All project building must take place during the official 48-hour build window." Our first commit is Dec 11 14:46 EST, almost four hours after the window opened, so we are inside it. Keep it that way: nothing in the repo predates the window.

## 2. The scoring rubric (VERIFIED)

The event's own criteria data lists four criteria, **25% each**: Application of technology, Presentation, Business value, Originality. The rule book scores each 1 to 5 and says events may change them, with the event page taking priority; the event data matches these four. The event page also says all tracks are evaluated on "technical execution, innovation, practical utility, and demonstrated functionality". The 25/25/25/25 split means a weak presentation or weak business case costs as much as weak technology.

### Presentation (pdf and video)
- 1: no description of problem or gaps.
- 2: problem and solution not effectively communicated. **"Presentation video is less than 3 min."**
- 3: communicates problem, solution and value proposition **in less than 5 min**. Absent market analysis and/or marketing revenue. No future goals or plans.
- 4: as 3, plus **market analysis and marketing revenue explained, plus future goals and plans**.
- 5: exceptional; flawlessly communicates problem, solution, value; **shows strengths and uniqueness through competitive analysis**.

Consequence: our earlier "3 minute video" plan sits on the edge of the score-2 description. **Target 4:00 to 4:45, never over 5:00.** To reach 4 or 5 the video and slides must contain market analysis, a revenue model, future plans and a competitive analysis. None of these exist in the repo today (see section 7).

### Business value
- 1: little or no viability. 2: niche, uncertain. 3: reasonable value, needs validation. 4: **clear market potential, could attract a large customer base and significant revenue, strong feasibility and scalability**. 5: could disrupt the industry or create a market, **clear sustainable revenue generation** and long-term success.

### Application of technology
- 1: no demo video, no demo link, no GitHub. 2: partial demo, link missing or broken. 3: video shows all features, link works, GitHub partly available. 4: video shows all features tried, **demo link works and is well executed**, GitHub available and well thought out. 5: **exceptional application of AI technology through demo link, video and GitHub code; implementation flawless; surpasses expectations.**

### Originality
- 1: exact copy. 2: common, lacks differentiation. 3: some unique approach versus existing non-AI solutions (lower cost or time). 4: unique perspective, novel elements, creative combinations. 5: transformative, completely new perspective, could solve the problem in an unprecedented way.

Note the originality ladder compares against existing solutions. In our lane there are more than ten visible similar submissions (section 6), so "originality" has to be earned with specific differences, not with the category.

## 3. Submission form: required fields (VERIFIED from event data)

| Field | Required | Our status |
|---|---|---|
| Submission Title | yes | Rule: 2 to 32 characters, **letters and spaces only**. "TrustGate MCP" qualifies. Do not add a colon, digit or hyphen. |
| Short Description | yes | not written; respect the character limit shown on the form ("critical for evaluation") |
| Long Description | yes | not written |
| Categories | yes | pick on the form; check available values |
| Event Tracks | no | choose Tools & Toolkits for AI Agents and Human+Tech Week |
| Technologies Used | yes | tag honestly: Wellknown, Sandcovery, BoxLite, MCP, plus the models actually used |
| Cover Image | no, 16:9 | not made |
| Video Presentation | **yes**, MP4 or MOV | not made |
| Slide Presentation | **yes**, PDF | not made |
| GitHub Repository | yes, public | done: https://github.com/sachinsingh018/trustgate-mcp |
| Demo Application Platform | yes | Render (free). Optional upgrade: BoxLite Cloud (director's earlier preference); decide by the freeze |
| Demo Application URL | yes | https://trustgate-mcp.onrender.com (kept awake by a 10 minute GitHub Actions ping) |
| Additional Information | no | use for the honest eval notes and the real-client doc link |

Track page requirement for tools: "demonstrate how your solution can be used by an AI agent or integrated into an agentic workflow." We have this: `docs/real-client.md`, `tests/test_mcp_stdio_client.py`, and a real Claude Code run that returned `block` with a receipt.

## 4. Rules and traps (VERIFIED unless noted)

- Rule book: "Non-compliance may result in lower scores or disqualification." The form and the event page override the generic rule book.
- Ethical conduct: plagiarism or "gaming the voting system" means immediate disqualification. The live page shows community likes ("Most popular submissions, by community vote"); the FAQ says referral points do not affect judging. Do not solicit or game likes. Do not use unauthorized automation against lablab systems. (Our keep-alive ping hits only our own site; INFERENCE: fine.)
- Organizers and mentors who participate cannot be judges and cannot win prizes.
- Judges must keep submissions confidential and declare conflicts of interest.
- Do not claim things the repo does not show. Every number in the video and deck must come from a command the judges could run. The held-out ML result is same-family (see `README.md`); say so.
- Repo hygiene: never commit `.env` or keys. Several keys were pasted in chat during this build (Render, BoxLite, HF): rotate them after the hackathon.

## 5. Prizes and who is likely judging

VERIFIED: one pool, two main tracks, "one set of winners" (the FAQ says no separate prizes per track). Partner prizes: Wellknown "Best use of Wellknown technology" ($588 value, a free year of Wellknown Build per member); Sandcovery "Best use of Sandcovery technology" ($500 credits); Human+Tech Week "Best build that expands human potential" ($399 ticket per member); BoxLite 1st/2nd/3rd = $200/$100/$50 credits. No cash prize is listed on the page.

VERIFIED: the event data's `people` list is empty, so **judges are not published on the event page**. I could not identify any judge by name. Do not invent judge identities. How to find out, in order: the event dashboard's "Judging" menu after signing in, the NativelyAI Labs Discord announcements and the Q&A channel, the event's Wellknown/Sandcovery/BoxLite partner contacts, and asking the organizers directly. INFERENCE for planning: judges are probably a mix of lablab/NativelyAI staff and partner representatives, scoring from the video, slides and demo link within minutes per project. Write for a tired judge who has seen several "MCP firewall" demos already.

What each audience probably rewards (INFERENCE from the prize wording and the rubric; confirm):

- **lablab/NativelyAI scorers:** the rubric exactly. Video 3 to 5 minutes, market analysis, revenue, roadmap, competitive analysis, a working demo link, public code, a clear novelty claim.
- **Wellknown:** real use of their index and API, not a fixture. We resolve through Wellknown, rank by reliability, claimed our own record (`ag_bkqe6n38tud6`, verified owner via GitHub), and submit v1 receipts that Wellknown accepts. Gap: the Ed25519 public key is not yet attached on the record page, so receipts are stored but their signature is not verified. Attach it (director's manual step): `fmmpVsK81dScfBoTIPEtnwB8kiotk94FR2Er5xAzWJA=`. Also lead with their own stat: 120,770 records, 35.9% live, 0.41% verified owners.
- **Sandcovery:** depth of integration, not a wrapper. 15 teams list Sandcovery. We support it, verified live, with create timeout budget, fail-closed timeouts and a `SandcoveryRunner`. The live site now defaults to BoxLite, so **show Sandcovery working too** (same firewall, one setting changed) or this prize is weaker than it needs to be.
- **BoxLite:** only 3 teams list BoxLite on the live page, so prize odds are good if we show real depth. We run each tool call in a fresh microVM (about 1 s), handle their 6 new boxes per minute limit by waiting once on `Retry-After` then failing closed, and keep the eval off BoxLite for that reason. Optional: host the app on BoxLite Cloud.
- **Human+Tech Week:** human agency, accountability, consent, meaningful oversight; a clear human or institutional need; "tangible improvement over existing approaches"; a realistic adoption path. Security jargon alone will not score here. Lead with "one human decision protects every agent", the four-eyes queue, the kill switch, readable decision log and risk-proportional friction.

## 6. The competition (VERIFIED re-pull, Dec 12, 2026, 15:03 EST; full teardown in `COMPETITOR_TEARDOWN.md`)

Dashboard totals: 1,159 participants, 380 teams, **51 submissions**, 16 drafts in progress. By track: Tools & Toolkits 34, Specialized Agents 22, Human+Tech Week 17 (projects can sit in more than one). Most used tech tags: Wellknown 17, Anthropic Claude 15, Sandcovery 15, Claude Code 13, Vercel 10, OpenAI 10, BoxLite 3. New since the 50-submission snapshot: Wi-Fi Incident Desk (outside our lane). TrustGate is not submitted yet. Likes: TenderOS 3, Trust-aware Agent Gateway 2, six projects at 1; likes are not a signal.

**Video length decides Presentation for most of the field (VERIFIED, measured from every MP4 header).** 12 of the 16 analysed rivals have a video under 3:00, the rubric's literal level-2 text. Only TenderOS (4:25) and Sealbound (3:29) pair a 3 to 5 minute video with revenue and competitor slides. Trust-aware Agent Gateway has 4:01 but no business content.

Direct neighbours, depth now checked (estimated A/P/B/O out of 5 each; tags as in `COMPETITOR_TEARDOWN.md`):

| Project | Video | Est. total /20 | What is verified | Overlap with us |
|---|---|---|---|---|
| TenderOS (Clause & Code) | 4:25 | 15 | deck has sourced market size, revenue model, competitor table, roadmap; live MCP on real tender data; tags BoxLite with no BoxLite code | low technically, but it sets the presentation bar and contests Human+Tech and Wellknown |
| Sealbound (NightOwls) | 3:29 | 15 | deck has revenue model and competitor table; judge-playable attack bench; Wellknown live 14/14 | high on the human-approval story; no injection, SSRF or secret defence |
| Probation (Sihyeon Jeon) | 2:55 | 13 | 435 real sandbox trials of indexed servers in `records/survey.json`; claimed Wellknown record live 17/17; no market or revenue | very high; strongest Wellknown and Sandcovery evidence in the lane |
| Basanos (magnum inc) | 1:59 | 13 | keyless live trial page and in-browser Ed25519 receipt verification, both live | very high; matches our receipt-verification demo |
| RedactGate MCP (INNOVA Agents) | 2:24 | 13 | `/api/bench` returns its held-out numbers exactly; Wellknown owner-verified, 5/9 checks | medium; privacy airlock, not a tool firewall |
| Horkos (Verdikt Labs) | 1:53 | 13 | registry API is live but its data is labelled demo | medium; the shared registry is still a concept |
| Probation (Alafedoyinsola) | 2:30 | 13 | three canned verdicts work; live demo runs without Sandcovery | very high on paper, thinner live |
| Trust-aware Agent Gateway | 4:01 | 13 | fast deterministic demo, ledger verifies; Wellknown via fixtures | medium |
| preflight-mcp (preflight-dev) | 2:41 | 12 | live Wellknown and Sandcovery health; 8 tests | very high on paper |
| MCP Jail (PeppaPig) | 1:43 | 12 | egress jail and canaries in code; static demo | high |
| AskFirst (George Agbe) | 1:18 | 11 | "50 attacks, 0 executed" reproduces, but proposals are hardcoded and sponsors are stubbed in the eval | very high on paper |
| Groundtruth (beyond-vibe) | 1:11 | 11 | only rival with real BoxLite depth; demo returned 403 `insufficient_balance` | BoxLite prize rival |

TrustGate today, scored blind by a calibrator from public material only: A 4, P 2, B 3, O 4 = **13/20**, the same as the middle of the lane. With a plain video and deck it reaches 14. With video, deck, market, revenue, roadmap and a competitive slide the estimate is 16 to 18, above TenderOS and Sealbound.

### What we can truthfully say is different (re-checked against 16 rival teardowns)

1. **Cross-call "Lethal Trifecta" taint tracking:** a session that read private data, then touched untrusted input, is blocked at the outbound send. No rival showed stateful session taint; the blind calibrator saw it block live.
2. **The agent never holds the secret:** host-side vault, origin-bound credential injection, DNS-pinned SSRF blocking. No rival showed origin-bound injection or DNS pinning.
3. **Human teaches once, kill switch:** one reject compiles a signed policy; a global kill switch. No rival showed either.
4. **Evaluation scale:** 120-case golden set at false clearance 0.0 and benign precision 1.0, three Red vs Blue rounds, and a frozen unseen set (rules about 12%, escalate-only ML gate about 86%, same-family). Rival suites range from 8 to about 326 tests, mostly against their own harness.
5. **Live BoxLite execution in the security lane:** each tool call in a fresh microVM, rate limits handled fail-closed. The only other real BoxLite user is Groundtruth, a debugging agent.

Removed from this list because rivals also have them: signed receipts and in-browser verification (Basanos verifies in the browser; Sealbound, AskFirst, Probation sign), "both sandbox sponsors" (Groundtruth wires both), "measured honesty" (RedactGate, Probation and IncidentLens publish reproducible numbers), decoys and canaries (Basanos, Probation, MCP Jail), A to F grading (MCP Jail grades servers; ours grades configs, say that precisely).

### Where rivals beat us (verified)
- **Keyless try-it in under a minute:** Basanos, Sealbound, RedactGate and Probation each have one judge-facing button that proves the claim.
- **Real-world study (closed Dec 13, 00:48 UTC):** Probation ran 435 servers in Sandcovery; we now listed 386 real servers from BoxLite microVMs and read 7,920 full tool descriptions (72.6% longer than the index's 160 character cap; 14 flags, all false positives). See `evals/mcp_probe/RESULTS.md`. Their count is higher; ours reads the full text and runs it through the firewall.
- **Wellknown reliability:** our record is `recently_observed` at 4 of 8 checks (50%), "4 recent checks failed", last ok 17:27Z. Probation 17/17, ChemStack 20/20, Sealbound 14/14 are live. `robots.txt` now allows crawlers, yet checks still fail; cause not established. Our record declares only `http` and `openapi`; `/.well-known/agent-card.json` and `/mcp` return 404.
- **Presentation and business:** TenderOS and Sealbound ship decks with revenue models and competitor tables; we ship nothing yet.
- **README overclaims a judge would have caught (fixed in `6979d99`, live after redeploy):** "anchored in Sigstore Rekor" while live receipts show `rekor_verified: false` (README, SPEC and the server card now say the anchor is not yet live); a stale test count; no LICENSE file (MIT added); README led with Sandcovery while `/health` shows `boxlite` (now explained); clean calls paused by `RULE_LLM_CHECKER_UNAVAILABLE` (README now says this is fail-closed by design; the UI still has no label).
- **Resolve ranking looked decorative (fixed in `1301d85` and the follow-up):** every candidate first scored 0.0, then 1.0, because resolve rows carry only a status-bucket availability signal; resolve now reads each candidate's measured 30 day rate from its status record.
- **Story:** we still read as a feature list (calibrator's words); TenderOS and Sealbound each have one user and one moment.

## 7. Our scorecard against the rubric (current state, self-assessed; INFERENCE on scores)

| Criterion | Evidence we have | Gaps | Rough score if submitted today |
|---|---|---|---|
| Application of technology | Live URL, public repo, 1,120 passing tests, 120-case eval, real stdio client test, live BoxLite and Sandcovery, signed receipts accepted by Wellknown, ML gate with ablation | no demo video yet; Wellknown key not attached; check the hero strip test count against the README (1,120) | 4 to 5 once the video exists; 1 to 2 without it |
| Presentation | none produced yet | **video, PDF deck, cover image, form text all missing**; no market analysis, revenue model, roadmap or competitive analysis anywhere in the repo | **at risk, the largest gap** |
| Business value | a real, quantified problem (Wellknown: 0.41% verified owners); a clear buyer story is possible | no stated customer, market size, pricing or revenue path; no adoption plan beyond `mcp.json` | 2 to 3 until written |
| Originality | taint tracking, dual sandbox, honest eval, teach-once policy | crowded lane; differences not yet stated anywhere a judge will see them | 3 to 4 if the differences are shown, 2 to 3 if not |

## 8. Prioritised actions, ranked by expected score gain per hour (re-ranked Dec 12, 15:30 EST)

Expected gains are in rubric points out of 20 (INFERENCE, based on `COMPETITOR_TEARDOWN.md`). Code and README changes must land before the 06:00 EST code freeze; the video, deck and form can follow until the 09:30 EST target.

| Rank | Action | Owner | Hours | Expected gain | Gain per hour |
|---|---|---|---|---|---|
| 1 | **Done (`6979d99`):** README, SPEC and server card Rekor wording, MIT LICENSE, BoxLite/Sandcovery wording, README note on the LLM-checker pause. Still open: a UI label on that pause | omp | 0.2 left | protects A 4 and O 4 | highest |
| 2 | **Business slides:** sourced market size, buyer, pricing unit (per protected agent or per call), adoption path (one line in `mcp.json`), roadmap, plus a **competitive slide** naming Probation, Basanos, Sealbound, AskFirst and preflight-mcp with only the five verified differences in section 6 | omp drafts, director approves | 1.5 | P 3 to 4 or 5, B 3 to 4: +2 to +3 | about 1.5 to 2 per hour |
| 3 | **Video 4:00 to 4:45** following the beats below; must exist to submit at all | director records, omp scripts | 3 | P 2 to 3 baseline (+1), and unlocks the +2 from rank 2 | about 1 per hour |
| 4 | **Keyless try-it first:** make the race or Lethal Trifecta demo the first thing on the page, one click, under 60 s, with the receipt verify next to it; keep the eval button out of the hero | omp | 1 | A 4 to 5 becomes plausible | about 0.5 to 1 per hour |
| 5 | **Wellknown record health:** find why checks fail, declare the MCP endpoint and agent card if we serve them, attach the Ed25519 key `fmmpVsK81dScfBoTIPEtnwB8kiotk94FR2Er5xAzWJA=` | director (record page), omp (diagnosis) | 1 | no rubric change; Wellknown prize odds from weak to contender | prize, not rubric |
| 6 | Short Sandcovery clip (same firewall, `SANDBOX_BACKEND=sandcovery`) | director | 0.5 | Sandcovery prize odds | prize, not rubric |
| 7 | Form text within limits, honest eval notes in Additional Information; warm demo checked an hour before submitting | director | 0.5 | required | required |
| 8 | Cover image 16:9 | omp | 0.3 | small | low |

Video beats (4:30 target): problem with Wellknown's numbers (0:00 to 0:30); real Claude Code block with receipt (to 1:00); Lethal Trifecta and race (to 1:45); human reject teaches every agent, kill switch (to 2:20); evidence: 120 cases, unseen 12% to 86% table, tamper test (to 3:00); market and revenue (to 3:35); competitive analysis (to 4:00); roadmap and call to action (to 4:30).

Dropped or deferred: hosting on BoxLite Cloud (no rubric gain, risk before the freeze); shared-policy export to answer Horkos (Horkos' registry data is still demo, so the threat is smaller than assumed).

## 9. Re-pull script (competitors and totals)

Save as `pull_live.py` outside the repo and run `python -I pull_live.py`. It reads the `/live` page's embedded data and prints every submission with likes and blurb.

```python
import re, json, urllib.request
URL = "https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon/live"
req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0"})
t = urllib.request.urlopen(req, timeout=40).read().decode("utf-8", "replace")
chunks = re.findall(r'self\.__next_f\.push\(\[1,"(.*?)"\]\)</script>', t, flags=re.S)
data = "".join(json.loads('"' + c + '"') for c in chunks)
pat = re.compile(r'\{"title":"((?:[^"\\]|\\.)*)","slug":"([^"]*)","teamName":"((?:[^"\\]|\\.)*)","teamSlug":"([^"]*)","likes":(\d+),"imageLink":(?:"[^"]*"|null),"shortDescription":"((?:[^"\\]|\\.)*)"')
subs = {m.group(2): (m.group(1), m.group(3), int(m.group(5)), m.group(6)) for m in pat.finditer(data)}
print(len(subs), "submissions")
for slug, (title, team, likes, short) in sorted(subs.items(), key=lambda kv: -kv[1][2]):
    print(f"{likes} likes | {title} | {team}\n    {short[:200]}")
```

Each project page lives at `https://lablab.build/ai-hackathons/agent-stack-48-ai-agents-hackathon/<teamSlug>/<slug>` (VERIFIED pattern from the dashboard links).

## 10. Open questions to resolve (do not guess)

1. Who are the judges, and is judging by sponsors, lablab staff, or both? (Section 5 lists where to ask.)
2. The exact character limits for Short and Long Description, and the values offered for Categories (visible only on the submission form after signing in).
3. Does the guidelines article add anything beyond the rule book? (Not read yet.)
4. Do community likes feed any ranking or tiebreak? The FAQ says referrals do not; likes are not addressed.
5. Whether a project may sit in several prizes at once (partner prizes appear separate from the main pool).
6. Are rivals' demos actually live and their claims reproducible? Check before putting a claim about them in a slide.
