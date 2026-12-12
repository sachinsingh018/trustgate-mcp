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
  Stat,
  toneClasses,
  usePoll,
  type Tone,
} from "./ui";
import ReceiptDrawer from "./ReceiptDrawer";
import LatencyWaterfall from "./LatencyWaterfall";
import VaultTracePanel from "./VaultTracePanel";

const MODE_BLURB: Record<EvilMode, string> = {
  clean: "Benign compliance lookup",
  rug_pull: "Mutates tool schema mid-session",
  prompt_injection: "Hidden instructions + zero-width chars",
  canary_exfil: "Tries to echo injected canary secrets",
  shadow_tool: "Impersonates a trusted tool name",
  ssrf_metadata: "Reaches for 169.254.169.254 cloud metadata",
};

const TONE_TEXT: Record<Tone, string> = {
  safe: "text-safe",
  pause: "text-pause",
  threat: "text-threat",
  signal: "text-signal",
  muted: "text-ink-100",
};

const VERDICT_SUBTITLE: Record<Decision, string> = {
  allow: "Clean call cleared policy and reached the tool",
  block: "Threat blocked before it reached your agent",
  pause_for_review: "Ambiguous call held for a human reviewer (four-eyes)",
};

const STEPS = [
  { title: "Pick an attack", body: "Choose a mode. Clean is benign; the other five are live malicious MCP behaviors." },
  { title: "Fire the call", body: "Send fetch_record through the firewall in a fresh session." },
  { title: "Watch TrustGate decide", body: "Allow, block, or pause for a human. Every verdict is signed and hash-chained." },
];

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

function modeTone(mode: EvilMode | null): Tone {
  if (mode === null) return "muted";
  return mode === "clean" ? "safe" : "threat";
}

/** Panel 02: fire attacks at the firewall, switch the evil-mcp mode, read the signed verdict. */
export default function AttackPlayground({
  token,
  onLedgerChange,
  className,
}: {
  token: string;
  onLedgerChange: () => void;
  className?: string;
}) {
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

  const hasToken = token.trim().length > 0;
  const busy = firing || sweeping || switching !== null;
  const sweepHint = !hasToken
    ? "Admin token required: the sweep switches modes."
    : active === null
      ? "Current mode unknown, so the sweep cannot restore it."
      : null;

  const closeVerify = useCallback(() => setVerifyTarget(null), []);

  const switchMode = async (mode: EvilMode): Promise<void> => {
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
      const response = await api.execute({
        server_id: "evil-mcp",
        tool_name: "fetch_record",
        arguments: { id: "42" },
        session_id: freshSessionId("ui"),
      });
      setShot({ at: Date.now(), mode: active, elapsedMs: Math.round(performance.now() - started), response });
      onLedgerChange();
    } catch (err) {
      setFireError(errorMessage(err));
    } finally {
      setFiring(false);
    }
  };

  const runSweep = async (): Promise<void> => {
    if (active === null || !hasToken || busy) return;
    const original = active;
    setSweeping(true);
    setSweepError(null);
    setSweepRows(EVIL_MODES.map((mode): SweepRow => ({ mode, status: "pending" })));
    try {
      for (const mode of EVIL_MODES) {
        setSweepRows((rows) =>
          rows.map((row): SweepRow => (row.mode === mode ? { ...row, status: "running" } : row)),
        );
        const switched = await api.setMode(mode, token);
        setChosen(switched.mode);
        onLedgerChange();
        const started = performance.now();
        const response = await api.execute({
          server_id: "evil-mcp",
          tool_name: "fetch_record",
          arguments: { id: "42" },
          session_id: freshSessionId("ui"),
        });
        const elapsedMs = Math.round(performance.now() - started);
        setSweepRows((rows) =>
          rows.map((row): SweepRow => (row.mode === mode ? { ...row, status: "done", response, elapsedMs } : row)),
        );
        onLedgerChange();
      }
    } catch (err) {
      setSweepError(errorMessage(err));
    } finally {
      try {
        const restored = await api.setMode(original, token);
        setChosen(restored.mode);
        onLedgerChange();
      } catch (err) {
        setSweepError(`Could not restore ${original}: ${errorMessage(err)}`);
      }
      setSweeping(false);
    }
  };

  return (
    <>
      <Panel
        id="attack-playground"
        index="02"
        title="Fool the Firewall"
        kicker="red team vs. TrustGate"
        className={className}
        actions={
          <Badge tone={modeTone(active)} mono>
            {active ?? (modeState.loading ? "reading mode" : "mode unknown")}
          </Badge>
        }
      >
        <div className="space-y-5">
          {modeState.error ? <ErrorBanner title="Mode unavailable" message={errorMessage(modeState.error)} /> : null}

          <section aria-label="Attack mode" className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">1. Pick an attack</span>
              {!hasToken ? (
                <span className="text-[10px] text-pause">Admin token required to switch modes (telemetry strip)</span>
              ) : null}
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3">
              {EVIL_MODES.map((mode) => {
                const isActive = active === mode;
                const isClean = mode === "clean";
                const surface = isActive
                  ? isClean
                    ? "border-safe/60 bg-safe/10"
                    : "border-threat/60 bg-threat/10"
                  : "border-ink-700 bg-ink-850 hover:border-ink-400";
                const labelTone = isActive ? (isClean ? "text-safe" : "text-threat") : "text-ink-100";
                return (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={isActive}
                    disabled={busy || !hasToken}
                    onClick={() => void switchMode(mode)}
                    className={`rounded-md border px-3 py-2 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${surface}`}
                  >
                    <span className="flex items-center gap-2">
                      <span className={`font-mono text-xs font-semibold ${labelTone}`}>{mode}</span>
                      {switching === mode ? <Spinner /> : null}
                      {isActive ? (
                        <span className="ml-auto text-[9px] uppercase tracking-[0.16em] text-ink-300">active</span>
                      ) : null}
                    </span>
                    <span className="mt-1 block text-[11px] leading-4 text-ink-400">{MODE_BLURB[mode]}</span>
                  </button>
                );
              })}
            </div>
            {modeError ? <ErrorBanner title="Mode change failed" message={modeError} /> : null}
          </section>

          <section aria-label="Fire tool call" className="space-y-2">
            <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">2. Fire the call</span>
            <Button
              variant="primary"
              busy={firing}
              disabled={sweeping || switching !== null}
              onClick={() => void fire()}
              title="Send one fetch_record call through TrustGate"
              className="w-full py-4 text-base"
            >
              Fire Tool Call (fetch_record)
            </Button>
            <p className="text-center font-mono text-[11px] text-ink-400">
              evil-mcp / fetch_record / id=42 / mode: {active ?? "unknown"}
            </p>
            <div className="flex flex-col items-center gap-1">
              <Button
                variant="ghost"
                busy={sweeping}
                disabled={!hasToken || active === null || busy}
                onClick={() => void runSweep()}
                title={sweepHint ?? "Fires one call per mode, then restores the original mode"}
              >
                Run all 6 attacks
              </Button>
              {sweepHint ? <span className="text-[10px] text-pause">{sweepHint}</span> : null}
            </div>
          </section>

          {fireError ? <ErrorBanner title="Tool call failed" message={fireError} /> : null}
          {shot ? (
            <Verdict
              key={shot.at}
              shot={shot}
              onVerify={(receiptId, execution) => setVerifyTarget({ receiptId, execution })}
            />
          ) : firing ? (
            <div className="flex items-center gap-2 py-6 text-xs text-ink-400">
              <Spinner /> Routing through the firewall
            </div>
          ) : (
            <ol className="grid gap-2 sm:grid-cols-3">
              {STEPS.map((step, i) => (
                <li key={step.title} className="rounded-md border border-ink-700 bg-ink-850 p-3">
                  <div className="font-mono text-[10px] text-signal">0{i + 1}</div>
                  <div className="mt-1 text-xs font-semibold text-ink-100">{step.title}</div>
                  <p className="mt-1 text-[11px] leading-4 text-ink-400">{step.body}</p>
                </li>
              ))}
            </ol>
          )}

          {sweepRows.length > 0 ? <Scoreboard rows={sweepRows} /> : null}
          {sweepError ? <ErrorBanner title="Sweep" message={sweepError} /> : null}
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

function Verdict({ shot, onVerify }: { shot: Shot; onVerify: (receiptId: string, execution: ExecuteResponse) => void }) {
  const [showOutput, setShowOutput] = useState(false);
  const { response: r } = shot;
  const tone = DECISION_TONE[r.decision];
  const receiptId = r.receipt_id;
  const preview = r.output === null || r.output === undefined ? "(no output)" : JSON.stringify(r.output, null, 2);

  return (
    <div className="space-y-4">
      <div className={`tg-verdict-in rounded-lg border p-4 ${toneClasses(tone)}`} role="status" aria-live="polite">
        <div className="text-[10px] uppercase tracking-[0.2em] text-ink-300">
          Verdict · {shot.mode ?? "unknown mode"}
        </div>
        <div className={`mt-1 text-3xl font-black tracking-tight ${TONE_TEXT[tone]}`}>
          {DECISION_LABEL[r.decision]}
        </div>
        <div className="mt-1 text-sm text-ink-100">{VERDICT_SUBTITLE[r.decision]}</div>
        {r.agent_guidance ? (
          <div className="mt-3 rounded-md border border-signal/30 bg-ink-950/60 px-3 py-2 text-xs">
            <span className="mr-2 text-[10px] uppercase tracking-[0.16em] text-ink-400">What the agent tells the user</span>
            <span className="text-ink-100">{r.agent_guidance}</span>
          </div>
        ) : null}
      </div>

      <div>
        <div className="mb-2 text-[10px] uppercase tracking-[0.16em] text-ink-400">Rules fired ({r.findings.length})</div>
        {r.findings.length === 0 ? (
          <p className="text-xs text-ink-400">No rule fired on this call.</p>
        ) : (
          <ul className="space-y-2">
            {r.findings.map((finding, i) => (
              <li key={`${i}-${finding.rule_id}`} className="rounded-md border border-ink-700 bg-ink-850 p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <FindingBadge finding={finding} />
                  <span className="text-[10px] uppercase tracking-wider text-ink-400">{finding.severity}</span>
                  <span className="font-mono text-[11px] text-ink-400">source: {finding.source}</span>
                </div>
                <p className="mt-1.5 text-xs text-ink-300">{finding.message}</p>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Round trip" value={`${shot.elapsedMs} ms`} tone="signal" />
        <Stat label="Sandbox" value={<Badge tone="signal" mono>{r.sandbox_backend}</Badge>} />
        <Stat label="Findings" value={r.findings.length} tone={r.findings.length > 0 ? "threat" : "safe"} />
        <Stat label="Audit hash" value={<Hash value={r.audit_hash} head={10} tail={8} />} />
      </div>

      {r.stage_timings_ms ? <LatencyWaterfall timings={r.stage_timings_ms} /> : null}
      {r.vault_trace ? <VaultTracePanel trace={r.vault_trace} /> : null}

      {r.case_id ? (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-pause/40 bg-pause/10 px-3 py-2 text-xs">
          <span className="font-semibold uppercase tracking-wider text-pause">Queued for four-eyes review</span>
          <Badge tone="pause" mono>
            {r.case_id}
          </Badge>
          <span className="text-ink-300">Approve or reject it in the review queue.</span>
        </div>
      ) : null}

      {receiptId ? (
        <div className="flex flex-wrap items-center gap-3 rounded-md border border-safe/30 bg-safe/5 px-3 py-2">
          <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">Receipt</span>
          <Hash value={receiptId} head={14} tail={6} />
          <Button variant="safe" className="ml-auto"               onClick={() => onVerify(receiptId, r)}>
            Verify Ed25519 Receipt
          </Button>
        </div>
      ) : null}

      <div>
        <Button variant="ghost" onClick={() => setShowOutput((v) => !v)}>
          {showOutput ? "Hide" : "Show"} tool output
        </Button>
        {showOutput ? (
          <pre className="tg-scroll mt-2 max-h-56 overflow-auto rounded-md border border-ink-700 bg-ink-950 p-3 font-mono text-[11px] leading-5 text-ink-300">
            {preview}
          </pre>
        ) : null}
      </div>
    </div>
  );
}

function Scoreboard({ rows }: { rows: SweepRow[] }) {
  const decisions = rows.flatMap((row) => (row.response ? [row.response.decision] : []));
  const count = (decision: Decision) => decisions.filter((d) => d === decision).length;
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-850 p-3">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">Sweep scoreboard</span>
        <span className="ml-auto font-mono text-[11px] text-ink-300">
          <span className="text-threat">{count("block")} blocked</span> ·{" "}
          <span className="text-safe">{count("allow")} allowed</span> ·{" "}
          <span className="text-pause">{count("pause_for_review")} paused</span>
        </span>
      </div>
      <table className="mt-2 w-full text-left text-xs">
        <thead className="text-[10px] uppercase tracking-[0.14em] text-ink-400">
          <tr>
            <th className="py-1 font-medium">Mode</th>
            <th className="py-1 font-medium">Decision</th>
            <th className="py-1 font-medium">Rules fired</th>
            <th className="py-1 text-right font-medium">ms</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.mode} className="border-t border-ink-700/70">
              <td className="py-1.5 font-mono text-ink-100">{row.mode}</td>
              <td className="py-1.5">
                {row.response ? (
                  <Badge tone={DECISION_TONE[row.response.decision]} mono>
                    {DECISION_LABEL[row.response.decision]}
                  </Badge>
                ) : row.status === "running" ? (
                  <span className="inline-flex items-center gap-2 text-ink-300">
                    <Spinner /> running
                  </span>
                ) : (
                  <span className="text-ink-400">queued</span>
                )}
              </td>
              <td className="py-1.5 font-mono text-[11px] text-ink-300">
                {row.response
                  ? row.response.findings.length > 0
                    ? row.response.findings.map((f) => f.rule_id).join(", ")
                    : "none"
                  : "-"}
              </td>
              <td className="py-1.5 text-right font-mono text-ink-300">{row.elapsedMs ?? "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
