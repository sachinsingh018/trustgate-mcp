// Optimizer ablation (SquareCB vs Primal-Dual vs Static) loaded once from the live API.
import { useMemo, useState, type CSSProperties } from "react";
import { Area, AreaChart, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, errorMessage, type AblationPolicySeries, type AblationResponse } from "../api";
import {
  ChartDepthDefs,
  Empty,
  ErrorBanner,
  SegmentedControl,
  Spinner,
  Stat,
  usePoll,
  type SegmentOption,
  type Tone,
} from "./ui";

/** SVG id prefix for this chart's depth defs; the ablation chart renders once per page. */
const DEPTH_ID = "tg-ablation";

type Metric = "expected" | "realized";
type ChartRow = Record<string, number | undefined>;

const METRICS: readonly SegmentOption<Metric>[] = [
  { value: "expected", label: "Expected" },
  { value: "realized", label: "Realized" },
];

const METRIC_HINT: Record<Metric, string> = {
  expected: "Policy average: the quantity the paper's bound covers.",
  realized: "Sampled arms: overshoot on the arms actually drawn each round. Can exceed the bound.",
};

const EMERALD = "var(--color-safe)";
const CRIMSON = "var(--color-threat)";
const AMBER = "var(--color-pause)";
const SKY = "var(--color-signal)";
const AXIS_TICK = { fill: "var(--color-ink-400)", fontSize: 12 };
const GRID_STROKE = "var(--color-ink-700)";
const TOOLTIP_STYLE: CSSProperties = {
  backgroundColor: "var(--color-ink-900)",
  border: "1px solid var(--color-ink-700)",
  borderRadius: 6,
  fontSize: 12,
};
const TOOLTIP_ITEM_STYLE: CSSProperties = { color: "var(--color-ink-100)" };
const TOOLTIP_LABEL_STYLE: CSSProperties = { color: "var(--color-ink-300)" };
const DOWNSAMPLE_STRIDE = 5;
const HONESTY_NOTE =
  "The paper bounds expected policy cost. By Jensen's inequality, realized sampled arms can still overshoot, so both views are reported.";

const SQUARECB_PATTERN = /squarecb|cancellation/i;

/** Short display names so cards, legends and tooltips never truncate. The API keeps the backend policy name, which the details list shows in full. */
const DISPLAY_NAMES: Readonly<Record<string, string>> = {
  "Cancellation-Free SquareCB": "SquareCB",
  "Primal-Dual": "Primal-Dual",
  "Static Lowest-Latency": "Static Fastest",
};

function policyColor(name: string): string {
  if (SQUARECB_PATTERN.test(name)) return EMERALD;
  if (/primal/i.test(name)) return AMBER;
  if (/static/i.test(name)) return CRIMSON;
  return SKY;
}

function seriesFor(policy: AblationPolicySeries, metric: Metric): number[] {
  return metric === "expected" ? policy.cumulative_overshoot : policy.realized_cumulative_overshoot;
}

/** Every `DOWNSAMPLE_STRIDE`-th index, always including the last one. */
function sampleIndices(length: number): number[] {
  const indices: number[] = [];
  for (let i = 0; i < length; i += DOWNSAMPLE_STRIDE) indices.push(i);
  if (length > 0 && indices[indices.length - 1] !== length - 1) indices.push(length - 1);
  return indices;
}

/** API `realized_reduction_vs_*` is SquareCB's realized final overshoot divided by the baseline's, so below 1 means SquareCB overshoots less. */
function ratioLabel(ratio: number): string {
  if (!Number.isFinite(ratio)) return "n/a";
  const delta = Math.round(Math.abs(1 - ratio) * 100);
  if (delta === 0) return `${ratio.toFixed(2)}x, level`;
  return `${ratio.toFixed(2)}x, ${delta}% ${ratio < 1 ? "lower" : "higher"}`;
}

function ratioTone(ratio: number): Tone {
  if (!Number.isFinite(ratio)) return "muted";
  return ratio <= 1 ? "safe" : "pause";
}

/** Axis tick: at most two decimals, thousands abbreviated so the Y axis width stays fixed. */
function formatTick(value: number): string {
  if (Math.abs(value) >= 1000) return `${Number((value / 1000).toFixed(1))}k`;
  return String(Number(value.toFixed(2)));
}

function buildRoundTicks(rounds: number): number[] {
  if (rounds <= 1) return [1];
  const step = Math.max(1, Math.round(rounds / 5));
  const ticks = [1];
  for (let t = Math.max(2, step); t <= rounds - step / 2; t += step) ticks.push(t);
  ticks.push(rounds);
  return ticks;
}

function buildRows(data: AblationResponse, metric: Metric): ChartRow[] {
  const longest = data.policies.reduce((max, p) => Math.max(max, seriesFor(p, metric).length), 0);
  return sampleIndices(longest).map((i) => {
    const row: ChartRow = { round: i + 1 };
    data.policies.forEach((p, k) => {
      row[`p${k}`] = seriesFor(p, metric)[i];
    });
    return row;
  });
}

export default function AblationChart({
  className,
  showDetails = false,
  active,
}: {
  className?: string;
  showDetails?: boolean;
  active: boolean;
}) {
  const { data, error, loading, reload } = usePoll((signal) => api.ablation(signal), null, [], active);
  const [metric, setMetric] = useState<Metric>("expected");

  return (
    <section className={`flex flex-col gap-4 ${className ?? ""}`}>
      <div>
        <h3 className="text-[13px] font-medium text-ink-100">
          Risk-budget overshoot{data ? ` over ${data.rounds} rounds` : ""}
        </h3>
        <p className="mt-1 text-[12px] leading-5 text-ink-400">
          We compare three ways to pick a server: SquareCB (what TrustGate uses), Primal-Dual and always the
          fastest. Overshoot counts how far each one strays past its risk budget, so lower means fewer risky
          choices. The green line is TrustGate.
        </p>
      </div>
      {data ? (
        <>
          {error ? (
            <ErrorBanner title="Refresh failed" message={errorMessage(error)} onRetry={reload} busy={loading} />
          ) : null}
          {active && <AblationBody data={data} metric={metric} onMetricChange={setMetric} showDetails={showDetails} />}
        </>
      ) : error ? (
        <ErrorBanner title="Ablation unavailable" message={errorMessage(error)} onRetry={reload} busy={loading} />
      ) : (
        <div role="status" className="flex h-[220px] items-center justify-center gap-2 text-xs text-ink-400">
          <Spinner /> Loading optimizer ablation
        </div>
      )}
    </section>
  );
}

function AblationBody({
  data,
  metric,
  onMetricChange,
  showDetails,
}: {
  data: AblationResponse;
  metric: Metric;
  onMetricChange: (next: Metric) => void;
  showDetails: boolean;
}) {
  const rows = useMemo(() => buildRows(data, metric), [data, metric]);
  const muRows = useMemo(
    () => sampleIndices(data.mu_trajectory.length).map((i) => ({ t: i + 1, mu: data.mu_trajectory[i] })),
    [data],
  );

  const roundTicks = useMemo(() => buildRoundTicks(data.rounds), [data.rounds]);
  const chartSummary = `Cumulative ${metric} overshoot for ${data.policies.length} policies over ${data.rounds} rounds`;

  if (data.policies.length === 0) return <Empty>The ablation returned no policy series.</Empty>;
  const muMax = data.mu_trajectory.reduce((max, v) => Math.max(max, v), 0);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <SegmentedControl label="Overshoot metric" options={METRICS} value={metric} onChange={onMetricChange} />
        <p className="min-w-44 flex-1 text-xs leading-5 text-ink-300">{METRIC_HINT[metric]}</p>
      </div>

      <ul className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        {data.policies.map((policy) => {
          const color = policyColor(policy.name);
          const values = seriesFor(policy, metric);
          const final = values.length > 0 ? values[values.length - 1] : null;
          return (
            <li key={policy.name} title={policy.name} className="min-w-0 rounded-xl border border-ink-700 bg-ink-850 px-3 py-3">
              <div className="mb-1 flex min-w-0 items-start gap-1.5 text-xs font-semibold leading-4 text-ink-200">
                <span className="mt-[3px] inline-block h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: color }} aria-hidden />
                <span className="min-w-0 break-words">{DISPLAY_NAMES[policy.name] ?? policy.name}</span>
              </div>
              <div className="font-mono text-lg font-semibold leading-6 tabular-nums" style={{ color }}>
                {final === null ? "n/a" : final.toFixed(2)}
              </div>
              <div className="text-xs text-ink-400">Final overshoot</div>
            </li>
          );
        })}
      </ul>

      {metric === "realized" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Stat
            label="Realized overshoot vs Primal-Dual"
            value={ratioLabel(data.realized_reduction_vs_primal_dual)}
            tone={ratioTone(data.realized_reduction_vs_primal_dual)}
          />
          <Stat
            label="Realized overshoot vs Static Fastest"
            value={ratioLabel(data.realized_reduction_vs_static)}
            tone={ratioTone(data.realized_reduction_vs_static)}
          />
        </div>
      ) : null}

      <div className="flex flex-col gap-1">
        <div className="flex items-center justify-between gap-2 text-xs text-ink-400">
          <span>Cumulative overshoot</span>
          <span className="font-mono">rounds 1 to {data.rounds}</span>
        </div>
        <div role="img" aria-label={chartSummary} className="tg-chart-well h-[236px] w-full min-w-0">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart data={rows} margin={{ top: 8, right: 16, bottom: 4, left: 0 }}>
              <ChartDepthDefs
                id={DEPTH_ID}
                colors={Object.fromEntries(data.policies.map((policy, k) => [`p${k}`, policyColor(policy.name)]))}
              />
              <CartesianGrid stroke={GRID_STROKE} strokeDasharray="3 3" />
              <XAxis
                dataKey="round"
                type="number"
                domain={[1, data.rounds]}
                ticks={roundTicks}
                tickMargin={8}
                padding={{ left: 6, right: 12 }}
                tick={AXIS_TICK}
                stroke={GRID_STROKE}
                tickLine={false}
              />
              <YAxis tick={AXIS_TICK} stroke={GRID_STROKE} tickLine={false} width={48} tickFormatter={formatTick} />
              <Tooltip
                isAnimationActive={false}
                contentStyle={TOOLTIP_STYLE}
                itemStyle={TOOLTIP_ITEM_STYLE}
                labelStyle={TOOLTIP_LABEL_STYLE}
                labelFormatter={(label) => `Round ${label}`}
                formatter={(value) => (typeof value === "number" ? value.toFixed(2) : String(value))}
              />
              {/* Fades under each line: depth only, drawn from the same values and kept out of the tooltip. */}
              {data.policies.map((policy, k) => (
                <Area
                  key={`fill-${policy.name}`}
                  type="monotone"
                  dataKey={`p${k}`}
                  stroke="none"
                  fill={`url(#${DEPTH_ID}-fill-p${k})`}
                  tooltipType="none"
                  legendType="none"
                  activeDot={false}
                  isAnimationActive={false}
                />
              ))}
              {data.policies.map((policy, k) => (
                <Line
                  key={policy.name}
                  type="monotone"
                  dataKey={`p${k}`}
                  name={DISPLAY_NAMES[policy.name] ?? policy.name}
                  stroke={policyColor(policy.name)}
                  strokeWidth={SQUARECB_PATTERN.test(policy.name) ? 3.5 : 2}
                  filter={`url(#${DEPTH_ID}-shadow)`}
                  dot={false}
                  isAnimationActive={false}
                />
              ))}
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {showDetails ? (
        <div role="region" aria-label="Ablation and math details" className="flex flex-col gap-4 border-t border-ink-700 pt-4">
          <div className="flex flex-col gap-1">
            <div className="flex items-center justify-between gap-2 text-xs text-ink-300">
              <span>Lagrange multiplier μ, rectified (no cancellation)</span>
              <span className="font-mono text-ink-400">
                max {data.mu_trajectory.length === 0 ? "n/a" : muMax.toFixed(3)}
              </span>
            </div>
            <div role="img" aria-label={`Lagrange multiplier over ${data.rounds} rounds`} className="tg-chart-well h-[72px] w-full min-w-0">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={muRows} margin={{ top: 4, right: 4, bottom: 0, left: 4 }}>
                  <ChartDepthDefs id={`${DEPTH_ID}-mu`} colors={{ mu: SKY }} />
                  <XAxis dataKey="t" hide />
                  <YAxis hide domain={[0, "auto"]} />
                  <Area
                    type="monotone"
                    dataKey="mu"
                    stroke={SKY}
                    fill={`url(#${DEPTH_ID}-mu-fill-mu)`}
                    filter={`url(#${DEPTH_ID}-mu-shadow)`}
                    strokeWidth={1.5}
                    dot={false}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-ink-400">
              <span>rounds {data.rounds}</span>
              <span>seed {data.seed}</span>
              <span>risk budget {data.risk_budget}</span>
              <span>n_arms {data.n_arms}</span>
            </div>
            <ul className="flex flex-col gap-1 font-mono text-xs text-ink-400">
              {data.policies.map((policy) => (
                <li key={policy.name}>
                  <span style={{ color: policyColor(policy.name) }}>{policy.name}</span> violation_ratio{" "}
                  {policy.violation_ratio.toFixed(3)}
                </li>
              ))}
            </ul>
            <p className="text-xs leading-5 text-ink-300">{HONESTY_NOTE}</p>
          </div>
        </div>
      ) : null}
    </div>
  );
}
