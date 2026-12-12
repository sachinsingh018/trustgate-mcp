import { useCallback, useState } from "react";
import {
  api,
  EVIL_MODES,
  errorMessage,
  freshSessionId,
  type Decision,
  type EvilMode,
  type ExecuteResponse,
} from "../api";
import { useAuth } from "../auth";
import {
  Badge,
  Button,
  DECISION_LABEL,
  DECISION_TONE,
  ErrorBanner,
  FindingBadge,
  Hash,
  Panel,
  Spinner,
  UnlockPrompt,
  toneClasses,
  usePoll,
  type Tone,
} from "./ui";
import ReceiptDrawer from "./ReceiptDrawer";
import LatencyWaterfall from "./LatencyWaterfall";
import VaultTracePanel from "./VaultTracePanel";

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

interface Shot {
  at: number;
  mode: EvilMode | null;
  elapsedMs: number;
  response: ExecuteResponse;
}

interface VerifyTarget {
  receiptId: string;
  execution: ExecuteResponse;
}

interface SweepRow {
  mode: EvilMode;
  status: "pending" | "running" | "done";
  response?: ExecuteResponse;
  elapsedMs?: number;
}

function executeOnce() {
  return api.execute({
    server_id: "evil-mcp",
    tool_name: "fetch_record",
    arguments: { id: "42" },
    session_id: freshSessionId("ui"),
  });
}

/** Fire one tool call at the synthetic EvilMCP server and read TrustGate's signed verdict. */
export default function AttackPlayground({
  token,
  onLedgerChange,
  onOpenQueue,
  className,
}: {
  token: string;
  onLedgerChange: () => void;
  onOpenQueue?: () => void;
  className?: string;
}) {
  const { hasToken, requestUnlock } = useAuth();
  const modeState = usePoll((signal) => api.getMode(signal), null, []);
  const [chosen, setChosen] = useState<EvilMode | null>(null);
  const active: EvilMode | null = chosen ?? modeState.data?.mode ?? null;

  const [switching, setSwitching] = useState<EvilMode | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const [firing, setFiring] = useState(false);
  const [fireError, setFireError] = useState<string | null>(null);
  const [shot, setShot] = useState<Shot | null>(null);
  const [sweeping, setSweeping] = useState(false);
  const [sweepRows, setSweepRows] = useState<SweepRow[]>([]);
  const [sweepError, setSweepError] = useState<string | null>(null);
  const [verifyTarget, setVerifyTarget] = useState<VerifyTarget | null>(null);

  const busy = firing || sweeping || switching !== null;
  const closeVerify = useCallback(() => setVerifyTarget(null), []);

  const switchMode = async (mode: EvilMode): Promise<void> => {
    if (!hasToken) {
      requestUnlock();
      return;
    }
    if (mode === active) return;
    setSwitching(mode);
    setModeError(null);
    try {
      const next = await api.setMode(mode, token);
      setChosen(next.mode);
      onLedgerChange();
    } catch (err) {
      setModeError(errorMessage(err));
    } finally {
      setSwitching(null);
    }
  };

  const fire = async (): Promise<void> => {
    setFiring(true);
    setFireError(null);
    const started = performance.now();
    try {
      const response = await executeOnce();
      setShot({ at: Date.now(), mode: active, elapsedMs: Math.round(performance.now() - started), response });
      onLedgerChange();
    } catch (err) {
      setFireError(errorMessage(err));
    } finally {
      setFiring(false);
    }
  };

  const runSweep = async (): Promise<void> => {
    if (!hasToken) {
      requestUnlock();
      return;
    }
    if (active === null || busy) return;
    const original = active;
    setSweeping(true);
    setSweepError(null);
    setSweepRows(EVIL_MODES.map((mode): SweepRow => ({ mode, status: "pending" })));
    try {
      for (const mode of EVIL_MODES) {
        setSweepRows((rows) => rows.map((row): SweepRow => (row.mode === mode ? { ...row, status: "running" } : row)));
        const switched = await api.setMode(mode, token);
        setChosen(switched.mode);
        const started = performance.now();
        const response = await executeOnce();
        const elapsedMs = Math.round(performance.now() - started);
        setSweepRows((rows) =>
          rows.map((row): SweepRow => (row.mode === mode ? { ...row, status: "done", response, elapsedMs } : row)),
        );
      }
    } catch (err) {
      setSweepError(errorMessage(err));
    } finally {
      try {
        const restored = await api.setMode(original, token);
        setChosen(restored.mode);
      } catch (err) {
        setSweepError(`Could not restore ${original}: ${errorMessage(err)}`);
      }
      onLedgerChange();
      setSweeping(false);
    }
  };

  return (
    <>
      <Panel
        id="attack-playground"
        title="Fool the Firewall"
        subtitle="Pick how the test MCP server behaves, run one tool call, and see what TrustGate decides."
        className={className}
      >
        <div className="flex flex-col gap-5">
          {modeState.error ? <ErrorBanner title="Scenario unavailable" message={errorMessage(modeState.error)} /> : null}

          <div role="group" aria-labelledby="scenario-label" className="flex flex-col gap-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span id="scenario-label" className="text-[13px] font-medium text-ink-200">Server behavior</span>
              <UnlockPrompt action="switch scenarios" />
            </div>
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
                    onClick={() => void switchMode(mode)}
                    className={`tg-press rounded-lg px-3 py-2.5 text-left focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-signal disabled:cursor-not-allowed ${
                      isActive ? "bg-ink-700 shadow-[inset_0_0_0_1px_rgb(203_213_225/0.18)]" : "hover:bg-ink-800/80"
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
                      {switching === mode ? <Spinner /> : null}
                    </span>
                    <span className="mt-0.5 block pl-3.5 text-[11px] leading-4 text-ink-400">{info.blurb}</span>
                  </button>
                );
              })}
            </div>
            {modeError ? <ErrorBanner title="Could not switch scenario" message={modeError} /> : null}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              busy={firing}
              disabled={sweeping || switching !== null}
              onClick={() => void fire()}
              title="Send one fetch_record call to the test server through TrustGate"
              className="min-h-10 px-5 text-sm"
            >
              Run Scenario
            </Button>
            <Button
              variant="ghost"
              busy={sweeping}
              disabled={active === null || busy}
              onClick={() => void runSweep()}
              title="Run one call per scenario, then restore the current one"
              className="min-h-10"
            >
              Run all 6
            </Button>
            <span className="ml-auto font-mono text-[11px] text-ink-400">
              evil-mcp / fetch_record{active ? ` / ${active}` : ""}
            </span>
          </div>

          {fireError ? <ErrorBanner title="Tool call failed" message={fireError} /> : null}

          {shot ? (
            <Verdict
              key={shot.at}
              shot={shot}
              onOpenQueue={onOpenQueue}
              onVerify={(receiptId, execution) => setVerifyTarget({ receiptId, execution })}
            />
          ) : (
            <div className="flex min-h-40 flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-ink-700 px-6 py-10 text-center">
              {firing ? (
                <span className="inline-flex items-center gap-2 text-sm text-ink-300">
                  <Spinner /> Routing through the firewall
                </span>
              ) : (
                <>
                  <span className="text-sm text-ink-300">The verdict will appear here.</span>
                  <span className="text-xs text-ink-400">
                    Try Clean lookup first, then a Rug pull to see the difference.
                  </span>
                </>
              )}
            </div>
          )}

          {sweepRows.length > 0 ? <Scoreboard rows={sweepRows} /> : null}
          {sweepError ? <ErrorBanner title="Sweep stopped" message={sweepError} /> : null}
        </div>
      </Panel>
      {verifyTarget !== null ? (
        <ReceiptDrawer
          key={verifyTarget.receiptId}
          receiptId={verifyTarget.receiptId}
          execution={verifyTarget.execution}
          onClose={closeVerify}
        />
      ) : null}
    </>
  );
}

function Verdict({
  shot,
  onOpenQueue,
  onVerify,
}: {
  shot: Shot;
  onOpenQueue?: () => void;
  onVerify: (receiptId: string, execution: ExecuteResponse) => void;
}) {
  const [showOutput, setShowOutput] = useState(false);
  const { response: r } = shot;
  const tone = DECISION_TONE[r.decision];
  const receiptId = r.receipt_id;
  const preview = r.output === null || r.output === undefined ? "(no output)" : JSON.stringify(r.output, null, 2);

  return (
    <div className="flex flex-col gap-5">
      <div className={`tg-verdict-in rounded-xl border p-5 ${toneClasses(tone)}`} role="status" aria-live="polite">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <span className={`text-4xl font-black tracking-tight ${TONE_TEXT[tone]}`}>{VERDICT_WORD[r.decision]}</span>
          <span className="text-xs text-ink-300">
            {shot.mode ? MODE_INFO[shot.mode].label : "unknown scenario"} · {shot.elapsedMs} ms · {r.sandbox_backend}{" "}
            sandbox
          </span>
        </div>
        <p className="mt-2 text-sm text-ink-100">{VERDICT_SUBTITLE[r.decision]}</p>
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

      {r.case_id ? (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-pause/30 bg-pause/5 px-4 py-3 text-[13px]">
          <span className="text-ink-200">Held for human review in the four-eyes queue.</span>
          {onOpenQueue ? (
            <Button variant="pause" className="ml-auto" onClick={onOpenQueue}>
              Review it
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
                  <span className="text-[11px] text-ink-400">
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
            Verify Ed25519 Receipt (1-Byte Tamper Test)
          </Button>
        ) : null}
        <Button variant="ghost" onClick={() => setShowOutput((v) => !v)} className="border-transparent bg-transparent">
          {showOutput ? "Hide" : "Show"} raw output
        </Button>
        <span className="ml-auto flex items-center gap-1.5 text-[11px] text-ink-400">
          audit <Hash value={r.audit_hash} head={8} tail={6} />
        </span>
      </div>
      {showOutput ? (
        <pre className="tg-scroll max-h-56 overflow-auto rounded-lg border border-ink-700 bg-ink-950 p-3 font-mono text-[11px] leading-5 text-ink-300">
          {preview}
        </pre>
      ) : null}
    </div>
  );
}

function Scoreboard({ rows }: { rows: SweepRow[] }) {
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
              <Badge tone={DECISION_TONE[row.response.decision]}>{DECISION_LABEL[row.response.decision]}</Badge>
            ) : row.status === "running" ? (
              <span className="inline-flex items-center gap-2 text-ink-300">
                <Spinner /> running
              </span>
            ) : (
              <span className="text-ink-400">queued</span>
            )}
            <span className="ml-auto font-mono text-[11px] tabular-nums text-ink-400">
              {row.elapsedMs !== undefined ? `${row.elapsedMs} ms` : ""}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
