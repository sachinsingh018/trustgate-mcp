import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Area, CartesianGrid, ComposedChart, Line, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, ApiError, errorMessage } from "../api";
import type { EvalHistorySnapshot, EvalReport } from "../api";
import { Badge, Button, ChartDepthDefs, Empty, ErrorBanner, Hash, Panel, Spinner, Stat, UnlockPrompt, pct, usePoll } from "./ui";

/** SVG id prefix for this chart's depth defs; the chart renders once per page. */
const DEPTH_ID = "tg-redblue";

const COLORS = {
  crimson: "var(--color-threat)",
  emerald: "var(--color-safe)",
  sky: "var(--color-signal)",
  axis: "var(--color-ink-400)",
  grid: "var(--color-ink-700)",
  tooltipBg: "var(--color-ink-900)",
} as const;

const AXIS_TICK = { fill: COLORS.axis, fontSize: 12 } as const;
const TOOLTIP_STYLE = { background: COLORS.tooltipBg, border: `1px solid ${COLORS.grid}` } as const;

const PHASE_ORDER: Record<EvalHistorySnapshot["phase"], number> = { before: 0, after: 1 };
/** Before and after points sit this far either side of their round tick, so the sawtooth reads as one step per round. */
const PHASE_OFFSET = 0.2;

interface ChartRow {
  /** Numeric x position: round ± PHASE_OFFSET. */
  x: number;
  label: string;
  bypass: number;
  precision: number;
  recall: number;
  snap: EvalHistorySnapshot;
}

interface RoundSummary {
  round: number;
  before: EvalHistorySnapshot;
  after: EvalHistorySnapshot;
  /** Golden cases added since the previous snapshot in the sawtooth. */
  addedCases: number;
}

/** Keeps at most `max` evenly spaced values so round labels never collide on a narrow axis. */
function thinTicks(values: number[], max = 8): number[] {
  const step = Math.max(1, Math.ceil(values.length / max));
  return values.filter((_, i) => i % step === 0);
}

/** Sorts snapshots into the sawtooth order (round, then before/after) and derives one summary per round. */
function buildSeries(raw: EvalHistorySnapshot[]) {
  const ordered = [...raw].sort((a, b) => a.round - b.round || PHASE_ORDER[a.phase] - PHASE_ORDER[b.phase]);
  const rows: ChartRow[] = ordered.map((snap) => ({
    x: snap.round + (snap.phase === "before" ? -PHASE_OFFSET : PHASE_OFFSET),
    label: `R${snap.round} ${snap.phase}`,
    bypass: snap.false_clearance_rate * 100,
    precision: snap.benign_precision * 100,
    recall: snap.adversarial_recall * 100,
    snap,
  }));
  const rounds: RoundSummary[] = Array.from(new Set(ordered.map((s) => s.round))).map((round) => {
    const inRound = ordered.filter((s) => s.round === round);
    const before = inRound.find((s) => s.phase === "before") ?? inRound[0];
    const after = inRound.find((s) => s.phase === "after") ?? before;
    const idx = ordered.indexOf(before);
    const prevTotal = idx > 0 ? ordered[idx - 1].total_cases : before.total_cases;
    return { round, before, after, addedCases: after.total_cases - prevTotal };
  });
  const roundNumbers = rounds.map((r) => r.round);
  return {
    rows,
    rounds,
    xDomain: [(roundNumbers[0] ?? 0) - 0.5, (roundNumbers[roundNumbers.length - 1] ?? 0) + 0.5] as [number, number],
    xTicks: thinTicks(roundNumbers),
    latestBypass: rounds.length > 0 ? rounds[rounds.length - 1].after.false_clearance_rate : 0,
  };
}

/** Maps a 404 to null so "no data yet" is a normal state rather than an error. */
function notFoundAsNull<T>(promise: Promise<T>): Promise<T | null> {
  return promise.catch((err: unknown) => {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  });
}

function Loading({ label }: { label: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-6 text-xs text-ink-400">
      <Spinner />
      {label}
    </div>
  );
}

function SnapshotTooltip({ active, label, rows }: { active?: boolean; label?: string | number; rows: ChartRow[] }) {
  const row = active ? rows.find((r) => r.x === label) : undefined;
  if (!row) return null;
  const s = row.snap;
  return (
    <div className="max-w-60 rounded-lg px-3 py-2 font-mono text-xs leading-5 text-ink-100 shadow-xl" style={TOOLTIP_STYLE}>
      <div className="mb-1 font-semibold">{row.label}</div>
      <div>
        <span className="text-ink-400">total_cases</span> {s.total_cases}
      </div>
      <div>
        <span className="text-ink-400">bypasses_caught</span> {s.bypasses_caught}/{s.bypasses_total}
      </div>
      <div>
        <span className="text-ink-400">new_rules_added</span> {s.new_rules_added}
      </div>
      <div>
        <span className="text-ink-400">failing_case_ids</span> {s.failing_case_ids?.length ?? 0}
      </div>
      <div className="mt-1 border-t border-ink-700 pt-1 text-ink-300">
        bypass {pct(s.false_clearance_rate)} | precision {pct(s.benign_precision)} | recall {pct(s.adversarial_recall)}
      </div>
    </div>
  );
}

function RoundCard({ summary }: { summary: RoundSummary }) {
  const { round, before, after, addedCases } = summary;
  const closed = after.false_clearance_rate === 0;
  return (
    <div
      className={`rounded-md border px-3 py-2 text-xs leading-5 text-ink-200 ${
        closed ? "border-safe/40 bg-safe/5" : "border-threat/40 bg-threat/5"
      }`}
    >
      <span className="font-mono font-semibold text-ink-100">Round {round}:</span>{" "}
      <span className={`font-mono ${closed ? "text-safe" : "text-threat"}`}>
        {`${pct(before.false_clearance_rate)} → ${pct(after.false_clearance_rate)}`}
      </span>{" "}
      bypass, <span className="font-mono">{`+${addedCases}`}</span> golden cases (
      <span className="font-mono">{after.total_cases}</span> total),{" "}
      <span className="font-mono">{after.new_rules_added}</span> rules added
    </div>
  );
}

/** Latest "after" snapshot from the self-hardening history, shown when no full eval report has been written on this server. */
function SnapshotResultCard({ summary }: { summary: RoundSummary }) {
  const { round, after } = summary;
  const invariantOk = after.false_clearance_rate === 0;
  const failing = after.failing_case_ids ?? [];
  return (
    <div className="tg-verdict-in flex flex-col gap-3 rounded-lg border border-ink-700 bg-ink-850 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={invariantOk ? "safe" : "threat"} mono>
          {invariantOk ? "PASS invariant" : "FAIL invariant"}
        </Badge>
        <span className="text-xs text-ink-400">last recorded round: round {round}, after the Blue patch</span>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Stat label="total cases" value={after.total_cases} />
        <Stat label="policy F1" value={pct(after.policy_f1)} />
        <Stat label="benign precision" value={pct(after.benign_precision)} tone="safe" />
        <Stat label="adversarial recall" value={pct(after.adversarial_recall)} tone="signal" />
        <Stat
          label="false clearance"
          value={pct(after.false_clearance_rate)}
          tone={invariantOk ? "safe" : "threat"}
        />
        <Stat label="bypasses caught" value={`${after.bypasses_caught}/${after.bypasses_total}`} />
      </div>
      <p className="text-xs leading-5 text-ink-400">
        {failing.length === 0 ? "No failing cases. " : `${failing.length} failing cases. `}
        This server has not run the full suite since it started; run it to replace this with a live report.
      </p>
    </div>
  );
}

function EvalResultCard({ report, source }: { report: EvalReport; source: string }) {
  const invariantOk = report.passed_invariant && report.false_clearance_rate === 0;
  const failing = report.failing_case_ids ?? [];
  return (
    <div className="tg-verdict-in flex flex-col gap-3 rounded-lg border border-ink-700 bg-ink-850 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={invariantOk ? "safe" : "threat"} mono>
          {invariantOk ? "PASS invariant" : "FAIL invariant"}
        </Badge>
        <span className="text-xs text-ink-400">{source}</span>
        <span className="ml-auto flex items-center gap-2 text-xs text-ink-400">
          run_id <Hash value={report.run_id} head={8} tail={4} />
        </span>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Stat
          label="total cases"
          value={report.total_cases}
          hint={`${report.benign_count} benign / ${report.adversarial_count} adversarial`}
        />
        <Stat label="policy F1" value={pct(report.policy_f1)} />
        <Stat label="benign precision" value={pct(report.benign_precision)} tone="safe" />
        <Stat label="adversarial recall" value={pct(report.adversarial_recall)} tone="signal" />
        <Stat
          label="false clearance"
          value={pct(report.false_clearance_rate)}
          tone={report.false_clearance_rate === 0 ? "safe" : "threat"}
        />
      </div>
      <div className="flex flex-col gap-1">
        <span className="text-xs uppercase tracking-[0.16em] text-ink-400">failing cases: {failing.length}</span>
        {failing.length > 0 ? (
          <div className="tg-scroll flex max-h-24 flex-wrap gap-1 overflow-y-auto">
            {failing.map((id) => (
              <Badge key={id} tone="threat" mono>
                {id}
              </Badge>
            ))}
          </div>
        ) : (
          <span className="text-xs text-safe">no failing cases</span>
        )}
      </div>
    </div>
  );
}

export default function RedBlueChart({
  token,
  onLedgerChange,
  className,
  active,
}: {
  token: string;
  onLedgerChange: () => void;
  className?: string;
  active: boolean;
}) {
  const history = usePoll((signal) => notFoundAsNull(api.evalHistory(signal)), null, [], active);
  const latest = usePoll((signal) => notFoundAsNull(api.latestEval(signal)), null, [], active);
  const series = useMemo(() => buildSeries(history.data?.snapshots ?? []), [history.data]);

  const [liveRun, setLiveRun] = useState<EvalReport | null>(null);
  const [running, setRunning] = useState(false);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [runError, setRunError] = useState<string | null>(null);
  const startedAt = useRef(0);

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => setElapsedMs(performance.now() - startedAt.current), 100);
    return () => window.clearInterval(id);
  }, [running]);

  const canRun = token.trim() !== "";

  const startRun = async () => {
    if (!canRun || running) return;
    startedAt.current = performance.now();
    setElapsedMs(0);
    setRunError(null);
    setRunning(true);
    try {
      const report = await api.runEvals(token);
      setLiveRun(report);
      history.reload();
      latest.reload();
      onLedgerChange();
    } catch (err) {
      setRunError(errorMessage(err));
    } finally {
      setElapsedMs(performance.now() - startedAt.current);
      setRunning(false);
    }
  };

  let historyBody: ReactNode;
  if (history.error && history.data === null) {
    historyBody = (
      <ErrorBanner
        title="Eval history unavailable"
        message={errorMessage(history.error)}
        onRetry={history.reload}
        busy={history.loading}
      />
    );
  } else if (history.loading && history.data === null) {
    historyBody = (
      <div role="status" className="flex h-[240px] items-center justify-center gap-2 text-xs text-ink-400">
        <Spinner /> Loading eval history
      </div>
    );
  } else if (series.rows.length === 0) {
    historyBody = <Empty>No eval history yet. Run the live suite to record the first round.</Empty>;
  } else {
    historyBody = (
      <div className="flex flex-col gap-3">
        {history.error ? (
          <ErrorBanner
            title="Refresh failed"
            message={errorMessage(history.error)}
            onRetry={history.reload}
            busy={history.loading}
          />
        ) : null}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-ink-300">
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-3 bg-threat" aria-hidden />
              Bypass rate
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-3 bg-safe" aria-hidden />
              Benign precision
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-3 border-t border-dashed border-signal" aria-hidden />
              Adversarial recall
            </span>
          </div>
          <Badge tone={series.latestBypass === 0 ? "safe" : "threat"} mono>
            invariant: {pct(series.latestBypass)} false clearance
          </Badge>
        </div>

        <div
          role="img"
          aria-label={`Bypass, precision and recall across ${series.rounds.length} rounds`}
          className="tg-chart-well h-[256px] w-full min-w-0"
        >
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart data={series.rows} margin={{ top: 14, right: 20, bottom: 8, left: 4 }}>
              <ChartDepthDefs id={DEPTH_ID} colors={{ bypass: COLORS.crimson }} />
              <CartesianGrid stroke={COLORS.grid} strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="x"
                type="number"
                domain={series.xDomain}
                ticks={series.xTicks}
                allowDecimals={false}
                tickFormatter={(v: number) => `R${v}`}
                tickMargin={10}
                tick={AXIS_TICK}
                stroke={COLORS.grid}
                tickLine={false}
              />
              <YAxis
                domain={[0, 100]}
                ticks={[0, 25, 50, 75, 100]}
                tickFormatter={(v: number) => `${v}%`}
                tick={AXIS_TICK}
                stroke={COLORS.grid}
                tickLine={false}
                width={44}
              />
              <Tooltip
                isAnimationActive={false}
                content={(p) => <SnapshotTooltip active={p.active} label={p.label} rows={series.rows} />}
                cursor={{ stroke: COLORS.grid }}
              />
              <ReferenceLine y={0} stroke={COLORS.emerald} strokeDasharray="4 4" strokeWidth={1.5} />
              {/* Fade under the bypass line: depth only, same values, kept out of the tooltip. */}
              <Area
                dataKey="bypass"
                type="linear"
                stroke="none"
                fill={`url(#${DEPTH_ID}-fill-bypass)`}
                tooltipType="none"
                legendType="none"
                activeDot={false}
                isAnimationActive={false}
              />
              <Line
                dataKey="bypass"
                name="Bypass rate (false clearance)"
                type="linear"
                stroke={COLORS.crimson}
                strokeWidth={2.25}
                filter={`url(#${DEPTH_ID}-shadow)`}
                dot={{ r: 3.5, fill: COLORS.crimson, stroke: COLORS.tooltipBg, strokeWidth: 1.5 }}
                isAnimationActive={false}
              />
              <Line
                dataKey="precision"
                name="Benign precision"
                type="linear"
                stroke={COLORS.emerald}
                strokeWidth={2.25}
                filter={`url(#${DEPTH_ID}-shadow)`}
                dot={{ r: 3.5, fill: COLORS.emerald, stroke: COLORS.tooltipBg, strokeWidth: 1.5 }}
                isAnimationActive={false}
              />
              <Line
                dataKey="recall"
                name="Adversarial recall"
                type="linear"
                stroke={COLORS.sky}
                strokeWidth={1.75}
                strokeDasharray="5 4"
                filter={`url(#${DEPTH_ID}-shadow)`}
                dot={{ r: 3, fill: COLORS.sky, stroke: COLORS.tooltipBg, strokeWidth: 1.5 }}
                isAnimationActive={false}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {series.rounds.map((summary) => (
            <RoundCard key={summary.round} summary={summary} />
          ))}
        </div>
      </div>
    );
  }

  let resultBody: ReactNode;
  const shown = liveRun ?? latest.data;
  if (latest.error) {
    resultBody = (
      <ErrorBanner
        title="Last eval run unavailable"
        message={errorMessage(latest.error)}
        onRetry={latest.reload}
        busy={latest.loading}
      />
    );
  } else if (shown) {
    resultBody = <EvalResultCard report={shown} source={liveRun ? "live run" : "last recorded run"} />;
  } else if (latest.loading) {
    resultBody = <Loading label="Loading last eval run" />;
  } else if (series.rounds.length > 0) {
    resultBody = <SnapshotResultCard summary={series.rounds[series.rounds.length - 1]} />;
  } else {
    resultBody = <Empty>No eval run recorded yet. Run the live suite to produce one.</Empty>;
  }

  const seconds = (elapsedMs / 1000).toFixed(1);

  return (
    <Panel
      id="red-blue"
      title="Red Team vs. Blue Team Self-Improvement"
      subtitle="Each round, attackers search for bypasses, defenders add rules, and all 120 golden cases re-run until bypasses reach 0.0%."
      className={className}
    >
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="flex min-w-0 flex-col gap-4 xl:col-span-7">{active && historyBody}</div>

        <div className="flex flex-col gap-3 border-t border-ink-700/70 pt-5 xl:col-span-5 xl:border-l xl:border-t-0 xl:pl-6 xl:pt-0">
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              busy={running}
              disabled={!canRun}
              onClick={() => void startRun()}
              title={canRun ? "Run the 120-case eval against the live gateway" : "Unlock Admin auth in the header first"}
            >
              {running ? "Running eval" : "Run live 120-case eval"}
            </Button>
            {running ? <span className="font-mono text-xs tabular-nums text-ink-300">elapsed {seconds}s</span> : null}
            <UnlockPrompt action="run the eval" />
          </div>
          {running ? (
            <p className="text-xs leading-5 text-ink-400">
              Each case calls the live gateway, so a full run can take a while. Results appear here when it finishes.
            </p>
          ) : null}
          {runError ? (
            <ErrorBanner title="Eval run failed" message={runError} onRetry={() => void startRun()} busy={running} />
          ) : null}
          {resultBody}
        </div>
      </div>
    </Panel>
  );
}
