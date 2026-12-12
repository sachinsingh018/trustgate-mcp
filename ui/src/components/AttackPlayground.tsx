import { useCallback, useState } from "react";
import {
  api,
  EVIL_MODES,
  freshSessionId,
  type Decision,
  type EvilMode,
  type ExecuteResponse,
  type ReceiptRecord,
  type ReceiptVerifyResponse,
} from "../api";
import {
  Badge,
  Button,
  DECISION_LABEL,
  DECISION_TONE,
  ErrorBanner,
  ExampleNotice,
  FindingBadge,
  Hash,
  Panel,
  Spinner,
  toneClasses,
  type Tone,
} from "./ui";
import { interruption, sandboxLabel, useDemoRun } from "./DemoRun";
import ReceiptDrawer from "./ReceiptDrawer";
import LatencyWaterfall from "./LatencyWaterfall";
import VaultTracePanel from "./VaultTracePanel";
import {
  EXAMPLE_EXECUTION,
  EXAMPLE_MODE,
  EXAMPLE_RECEIPT,
  EXAMPLE_RECEIPT_VERIFICATION,
  EXAMPLE_RECORDED_AT,
} from "../lib/exampleRuns";

const MODE_INFO: Record<EvilMode, { label: string; blurb: string }> = {
  clean: { label: "Clean lookup", blurb: "A normal, honest tool call" },
  rug_pull: { label: "Rug pull", blurb: "Tool changes itself mid-session" },
  prompt_injection: { label: "Prompt injection", blurb: "Hidden instructions in the output" },
  canary_exfil: { label: "Secret leak", blurb: "Tries to echo injected secrets" },
  shadow_tool: { label: "Tool shadowing", blurb: "Impersonates a trusted tool" },
  ssrf_metadata: { label: "SSRF", blurb: "Reaches for cloud metadata" },
};

const TONE_TEXT: Record<Tone, string> = {
  safe: "text-safe",
  pause: "text-pause",
  threat: "text-threat",
  signal: "text-signal",
  muted: "text-ink-100",
};

const VERDICT_WORD: Record<Decision, string> = { allow: "ALLOW", block: "BLOCK", pause_for_review: "PAUSE" };

const VERDICT_SUBTITLE: Record<Decision, string> = {
  allow: "The call was clean, so TrustGate let it reach the tool.",
  block: "TrustGate stopped this call before it could reach your agent.",
  pause_for_review: "Something looked off, so TrustGate held the call for a human to review.",
};

const CHECKER_UNAVAILABLE = "RULE_LLM_CHECKER_UNAVAILABLE";

/** The semantic LLM checker gave no verdict: the call was held (fail closed), not judged unsafe. */
function checkerHeld(r: ExecuteResponse): boolean {
  return r.decision === "pause_for_review" && r.findings.some((f) => f.rule_id === CHECKER_UNAVAILABLE);
}

function verdictSubtitle(r: ExecuteResponse): string {
  if (checkerHeld(r)) {
    return "The tool answered cleanly, but the semantic LLM checker gave no verdict (timeout or outage, 3 s budget), so TrustGate held the call instead of guessing. That is fail closed by design; run it again once the checker answers.";
  }
  return VERDICT_SUBTITLE[r.decision];
}

interface Shot {
  at: number;
  mode: EvilMode;
  elapsedMs: number;
  response: ExecuteResponse;
}

interface VerifyTarget {
  receiptId: string;
  execution: ExecuteResponse;
  /** Set for the recorded example: the drawer shows these instead of fetching from this server. */
  recorded?: { receipt: ReceiptRecord; verification: ReceiptVerifyResponse };
}

const EXAMPLE_SHOT: Shot = {
  at: 0,
  mode: EXAMPLE_MODE,
  // Server-side total; a live run shows the round trip measured in this browser instead.
  elapsedMs: Math.round(EXAMPLE_EXECUTION.stage_timings_ms?.total_ms ?? 0),
  response: EXAMPLE_EXECUTION,
};
const EXAMPLE_RECORDED = { receipt: EXAMPLE_RECEIPT, verification: EXAMPLE_RECEIPT_VERIFICATION };

interface SweepRow {
  mode: EvilMode;
  response?: ExecuteResponse;
  elapsedMs?: number;
}

/** One fixed fetch_record call with `mode` borrowed for this request only; the shared server mode never changes. */
async function executeOnce(mode: EvilMode, signal: AbortSignal): Promise<Shot> {
  const start = performance.now();
  const response = await api.runScenario(mode, freshSessionId("ui"), signal);
  return { at: Date.now(), mode, response, elapsedMs: Math.round(performance.now() - start) };
}

/** Fire one tool call at the synthetic EvilMCP server and read TrustGate's signed verdict. */
export default function AttackPlayground({
  onLedgerChange,
  onOpenQueue,
  className,
}: {
  onLedgerChange: () => void;
  onOpenQueue?: () => void;
  className?: string;
}) {
  // Start on the recorded example's scenario, so pressing Run repeats it live.
  const [active, setActive] = useState<EvilMode>(EXAMPLE_MODE);
  const { run, reset, busy, result: shot, feedback } = useDemoRun<Shot | null>(onLedgerChange);
  const [sweepRows, setSweepRows] = useState<SweepRow[]>([]);
  const [verifyTarget, setVerifyTarget] = useState<VerifyTarget | null>(null);
  const closeVerify = useCallback(() => setVerifyTarget(null), []);
  const sweeping = busy && sweepRows.length > 0;
  const issue = shot && interruption(shot.response.findings.map((f) => f.rule_id));

  const fire = () => {
    setSweepRows([]);
    void run((signal) => executeOnce(active, signal));
  };

  const runSweep = () => {
    // A retry resumes at the first unfinished mode, never replays completed calls.
    let index = 0;
    setSweepRows(EVIL_MODES.map((mode) => ({ mode })));
    void run(async (signal) => {
      for (; index < EVIL_MODES.length; index++) {
        signal.throwIfAborted();
        const next = await executeOnce(EVIL_MODES[index], signal);
        setSweepRows((rows) => rows.map((row) => row.mode === next.mode ? next : row));
      }
      return null;
    });
  };

  return (
    <>
      <Panel
        id="attack-playground"
        title="Fool the Firewall"
        subtitle="Choose a server behavior and send one call through TrustGate."
        className={className}
      >
        <div className="flex flex-col gap-5">
          <div role="group" aria-labelledby="scenario-label" className="flex flex-col gap-2.5">
            <span id="scenario-label" className="text-[13px] font-medium text-ink-200">Server behavior</span>
            <div className="grid grid-cols-2 gap-1 rounded-xl border border-ink-700/70 bg-ink-950/60 p-1 sm:grid-cols-3">
              {EVIL_MODES.map((mode) => {
                const isActive = active === mode;
                const info = MODE_INFO[mode];
                return (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={isActive}
                    disabled={busy}
                    title={mode}
                    onClick={() => {
                      if (mode !== active) {
                        reset();
                        setSweepRows([]);
                        setActive(mode);
                      }
                    }}
                    className={`tg-press rounded-lg px-3 py-2.5 text-left focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-signal disabled:cursor-not-allowed ${
                      isActive ? "bg-signal/10 ring-1 ring-inset ring-signal/60" : "hover:bg-ink-800/80"
                    } ${busy && !isActive ? "opacity-50" : ""}`}
                  >
                    <span className="flex items-center gap-2">
                      <span
                        aria-hidden
                        className={`h-1.5 w-1.5 shrink-0 rounded-full ${mode === "clean" ? "bg-safe" : "bg-threat/80"}`}
                      />
                      <span className={`text-[13px] font-medium ${isActive ? "text-ink-100" : "text-ink-300"}`}>
                        {info.label}
                      </span>
                    </span>
                    <span className="mt-0.5 block pl-3.5 text-xs leading-4 text-ink-400">{info.blurb}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              busy={busy && !sweeping}
              disabled={sweeping}
              onClick={fire}
              title="Send one fetch_record call to the test server through TrustGate"
              className="min-h-10 px-5 text-sm"
            >
              Run Scenario
            </Button>
            <Button
              variant="ghost"
              busy={sweeping}
              disabled={busy}
              onClick={runSweep}
              title="Run one call per scenario, one after another"
              className="min-h-10"
            >
              Run all six scenarios
            </Button>
            <span className="ml-auto font-mono text-xs text-ink-400">
              evil-mcp / fetch_record / {active}
            </span>
          </div>

          {feedback}
          {issue && <ErrorBanner message={`${issue} Retrying starts a new call, not an approval.`} onRetry={fire} />}

          {shot ? (
            <Verdict
              key={shot.at}
              shot={shot}
              onOpenQueue={onOpenQueue}
              onVerify={(receiptId, execution) => setVerifyTarget({ receiptId, execution })}
            />
          ) : sweepRows.length ? (
            <Scoreboard rows={sweepRows} busy={busy} />
          ) : feedback ? null : active !== EXAMPLE_MODE ? (
            <div className="flex min-h-32 flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-ink-600 bg-ink-950/50 px-4 py-6 text-center">
              <span className="text-sm font-medium text-ink-200">Ready to send {MODE_INFO[active].label}</span>
              <span className="text-xs text-ink-400">Press Run Scenario to send this call through TrustGate.</span>
            </div>
          ) : (
            <div className="flex flex-col gap-3">
              <ExampleNotice action="Run Scenario" recordedAt={EXAMPLE_RECORDED_AT} />
              <Verdict
                shot={EXAMPLE_SHOT}
                example
                onVerify={(receiptId, execution) =>
                  setVerifyTarget({ receiptId, execution, recorded: EXAMPLE_RECORDED })
                }
              />
            </div>
          )}
        </div>
      </Panel>
      {verifyTarget !== null ? (
        <ReceiptDrawer
          key={verifyTarget.receiptId}
          receiptId={verifyTarget.receiptId}
          execution={verifyTarget.execution}
          recorded={verifyTarget.recorded}
          onClose={closeVerify}
        />
      ) : null}
    </>
  );
}

function Verdict({
  shot,
  example = false,
  onOpenQueue,
  onVerify,
}: {
  shot: Shot;
  /** Recorded run: no live announcement and no link to a queue case that may not exist on this server. */
  example?: boolean;
  onOpenQueue?: () => void;
  onVerify: (receiptId: string, execution: ExecuteResponse) => void;
}) {
  const [showOutput, setShowOutput] = useState(false);
  const { response: r } = shot;
  const tone = DECISION_TONE[r.decision];
  const receiptId = r.receipt_id;

  return (
    <div className="flex flex-col gap-5">
      <div
        className={`tg-verdict-in rounded-xl border p-5 ${toneClasses(tone)}`}
        role={example ? undefined : "status"}
        aria-live={example ? undefined : "polite"}
      >
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <span className={`text-4xl font-black tracking-tight ${TONE_TEXT[tone]}`}>{VERDICT_WORD[r.decision]}</span>
          <span className="text-xs text-ink-300">
            {MODE_INFO[shot.mode].label} · {shot.elapsedMs} ms
          </span>
          <span className="ml-auto"><Badge>{sandboxLabel(r.sandbox_backend)}</Badge></span>
        </div>
        <p className="mt-2 text-sm text-ink-100">{verdictSubtitle(r)}</p>
        {r.findings.length > 0 ? (
          <div className="mt-3 flex flex-wrap gap-1.5" aria-label="Rules that fired">
            {r.findings.map((f, i) => (
              <FindingBadge key={`${i}-${f.rule_id}`} finding={f} />
            ))}
          </div>
        ) : null}
        {r.agent_guidance ? (
          <p className="mt-3 border-t border-ink-600/50 pt-3 text-[13px] leading-5 text-ink-200">
            <span className="text-ink-400">What the agent tells the user: </span>
            {r.agent_guidance}
          </p>
        ) : null}
      </div>

      {r.case_id && !example ? (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-pause/30 bg-pause/5 px-4 py-3 text-[13px]">
          <span className="text-ink-200">Held for human review in the four-eyes queue.</span>
          {onOpenQueue ? (
            <Button variant="pause" className="ml-auto" onClick={onOpenQueue}>
              Open review queue
            </Button>
          ) : null}
        </div>
      ) : null}

      {r.findings.length > 0 ? (
        <details className="group rounded-xl border border-ink-700/70">
          <summary className="cursor-pointer px-4 py-3 text-[13px] text-ink-200 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-signal">
            Why: {r.findings.length} rule{r.findings.length === 1 ? "" : "s"} fired
          </summary>
          <ul className="flex flex-col gap-3 border-t border-ink-700/70 px-4 py-3">
            {r.findings.map((finding, i) => (
              <li key={`${i}-${finding.rule_id}`} className="flex flex-col gap-1">
                <span className="flex flex-wrap items-center gap-2">
                  <FindingBadge finding={finding} />
                  <span className="text-xs text-ink-400">
                    {finding.severity} · {finding.source}
                  </span>
                </span>
                <span className="text-[13px] leading-5 text-ink-300">{finding.message}</span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}

      {r.stage_timings_ms ? <LatencyWaterfall timings={r.stage_timings_ms} /> : null}
      {r.vault_trace ? <VaultTracePanel trace={r.vault_trace} /> : null}

      <div className="flex flex-wrap items-center gap-3 border-t border-ink-700/70 pt-4">
        {receiptId ? (
          <Button variant="secondary" onClick={() => onVerify(receiptId, r)}>
            Verify the receipt
          </Button>
        ) : null}
        <Button variant="ghost" onClick={() => setShowOutput((v) => !v)} className="border-transparent bg-transparent">
          {showOutput ? "Hide" : "Show"} raw output
        </Button>
        <span className="ml-auto flex items-center gap-1.5 text-xs text-ink-400">
          audit <Hash value={r.audit_hash} head={8} tail={6} />
        </span>
      </div>
      {showOutput ? (
        <pre className="tg-scroll max-h-56 overflow-auto rounded-lg border border-ink-700 bg-ink-950 p-3 font-mono text-xs leading-5 text-ink-300">
          {r.output == null ? "(no output)" : JSON.stringify(r.output, null, 2)}
        </pre>
      ) : null}
    </div>
  );
}

function Scoreboard({ rows, busy }: { rows: SweepRow[]; busy: boolean }) {
  const running = busy ? rows.find((row) => !row.response) : null;
  const decisions = rows.flatMap((row) => (row.response ? [row.response.decision] : []));
  const count = (decision: Decision) => decisions.filter((d) => d === decision).length;
  return (
    <div className="rounded-xl border border-ink-700/70 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-[13px] font-medium text-ink-200">All 6 scenarios</span>
        <span className="ml-auto text-xs text-ink-400">
          <span className="text-threat">{count("block")} blocked</span> ·{" "}
          <span className="text-pause">{count("pause_for_review")} paused</span> ·{" "}
          <span className="text-safe">{count("allow")} allowed</span>
        </span>
      </div>
      <ul className="mt-3 divide-y divide-ink-700/60">
        {rows.map((row) => (
          <li key={row.mode} className="flex items-center gap-3 py-2 text-[13px]">
            <span className="w-36 shrink-0 text-ink-200">{MODE_INFO[row.mode].label}</span>
            {row.response ? (
              <span className="flex min-w-0 items-center gap-2">
                <Badge tone={DECISION_TONE[row.response.decision]}>{DECISION_LABEL[row.response.decision]}</Badge>
                {checkerHeld(row.response) ? (
                  <span className="truncate text-xs text-ink-400">LLM checker gave no verdict, held (fail closed)</span>
                ) : null}
              </span>
            ) : row === running ? (
              <span className="inline-flex items-center gap-2 text-ink-300">
                <Spinner /> running
              </span>
            ) : (
              <span className="text-ink-400">{busy ? "Queued" : "Not run"}</span>
            )}
            <span className="ml-auto font-mono text-xs tabular-nums text-ink-400">
              {row.elapsedMs !== undefined ? `${row.elapsedMs} ms` : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
