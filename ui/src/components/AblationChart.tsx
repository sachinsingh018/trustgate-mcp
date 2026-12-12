// Optimizer ablation (SquareCB vs Primal-Dual vs Static) loaded once from the live API.
import { useMemo, useState, type CSSProperties } from "react";
import { Area, AreaChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, errorMessage, type AblationPolicySeries, type AblationResponse } from "../api";
import { Empty, ErrorBanner, Spinner, Stat, usePoll } from "./ui";

type Metric = "expected" | "realized";
type ChartRow = Record<string, number | undefined>;

const METRICS: readonly { id: Metric; label: string }[] = [
  { id: "expected", label: "Expected policy overshoot" },
  { id: "realized", label: "Realized sampled overshoot" },
];

const EMERALD = "#10b981";
const CRIMSON = "#ef4444";
const AMBER = "#f59e0b";
const SKY = "#38bdf8";
const AXIS_TICK = { fill: "#6b7c96", fontSize: 10 };
const GRID_STROKE = "#1e2a3d";
const TOOLTIP_STYLE: CSSProperties = {
  backgroundColor: "#0b111c",
  border: "1px solid #1e2a3d",
  borderRadius: 6,
  fontSize: 11,
};
const TOOLTIP_ITEM_STYLE: CSSProperties = { color: "#e2e8f0" };
const TOOLTIP_LABEL_STYLE: CSSProperties = { color: "#6b7c96" };
const DOWNSAMPLE_STRIDE = 5;
const HONESTY_NOTE =
  "Honesty note: the paper bounds expected policy cost; by Jensen's inequality realized sampled arms can still overshoot, so we report both.";

const SQUARECB_PATTERN = /squarecb|cancellation/i;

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

/** API `realized_reduction_vs_*` is SquareCB realized final overshoot divided by the baseline's (a ratio). */
function ratioLabel(ratio: number, baseline: string): string {
  const delta = Math.round(Math.abs(1 - ratio) * 100);
  return `${ratio.toFixed(2)}x ${baseline} (${delta}% ${ratio <= 1 ? "lower" : "higher"})`;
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

export default function AblationChart() {
  const { data, error } = usePoll((signal) => api.ablation(signal), null, []);
  const [metric, setMetric] = useState<Metric>("expected");

  return (
    <section className="flex flex-col gap-4 border-t border-ink-700 pt-4">
      <h3 className="text-xs font-semibold uppercase tracking-[0.14em] text-ink-100">Constrained routing ablation</h3>
      {data ? (
        <AblationBody data={data} metric={metric} onMetricChange={setMetric} />
      ) : error ? (
        <ErrorBanner title="Ablation unavailable" message={errorMessage(error)} />
      ) : (
        <div className="flex items-center gap-2 text-xs text-ink-400">
          <Spinner /> loading optimizer ablation
        </div>
      )}
    </section>
  );
}

function AblationBody({
  data,
  metric,
  onMetricChange,
}: {
  data: AblationResponse;
  metric: Metric;
  onMetricChange: (next: Metric) => void;
}) {
  const rows = useMemo(() => buildRows(data, metric), [data, metric]);
  const muRows = useMemo(
    () => sampleIndices(data.mu_trajectory.length).map((i) => ({ t: i + 1, mu: data.mu_trajectory[i] })),
    [data],
  );

  if (data.policies.length === 0) return <Empty>The ablation returned no policy series.</Empty>;

  const muMax = data.mu_trajectory.reduce((max, v) => Math.max(max, v), 0);

  return (
    <div className="flex flex-col gap-4">
      <div role="group" aria-label="Overshoot metric" className="inline-flex self-start overflow-hidden rounded-md border border-ink-600">
        {METRICS.map((option) => (
          <button
            key={option.id}
            type="button"
            aria-pressed={metric === option.id}
            onClick={() => onMetricChange(option.id)}
            className={`px-3 py-1.5 text-xs font-semibold tracking-wide transition-colors ${
              metric === option.id ? "bg-signal/20 text-signal" : "bg-ink-800 text-ink-300 hover:text-ink-100"
            }`}
          >
            {option.label}
          </button>
        ))}
      </div>

      <ul className="grid grid-cols-1 gap-2 sm:grid-cols-3">
        {data.policies.map((policy) => {
          const color = policyColor(policy.name);
          const values = seriesFor(policy, metric);
          const final = values.length > 0 ? values[values.length - 1] : null;
          return (
            <li key={policy.name} className="min-w-0 rounded-md border border-ink-700 bg-ink-850 px-3 py-2">
              <div className="flex min-w-0 items-center gap-1.5 text-[11px] text-ink-300">
                <span className="inline-block h-2 w-2 shrink-0 rounded-full" style={{ backgroundColor: color }} aria-hidden />
                <span className="truncate">{policy.name}</span>
              </div>
              <div className="font-mono text-lg font-semibold leading-6" style={{ color }}>
                {final === null ? "n/a" : final.toFixed(2)}
              </div>
              <div className="text-[10px] uppercase tracking-[0.16em] text-ink-400">final overshoot</div>
            </li>
          );
        })}
      </ul>

      {metric === "realized" ? (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Stat
            label="SquareCB realized overshoot ratio"
            value={ratioLabel(data.realized_reduction_vs_primal_dual, "Primal-Dual")}
            tone="safe"
          />
          <Stat
            label="SquareCB realized overshoot ratio"
            value={ratioLabel(data.realized_reduction_vs_static, "Static")}
            tone="safe"
          />
        </div>
      ) : null}

      <ResponsiveContainer width="100%" height={220}>
        <LineChart data={rows} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
          <CartesianGrid stroke={GRID_STROKE} strokeDasharray="3 3" />
          <XAxis dataKey="round" tick={AXIS_TICK} stroke={GRID_STROKE} tickLine={false} />
          <YAxis tick={AXIS_TICK} stroke={GRID_STROKE} tickLine={false} width={48} />
          <Tooltip
            contentStyle={TOOLTIP_STYLE}
            itemStyle={TOOLTIP_ITEM_STYLE}
            labelStyle={TOOLTIP_LABEL_STYLE}
            formatter={(value) => (typeof value === "number" ? value.toFixed(2) : String(value))}
          />
          {data.policies.map((policy, k) => (
            <Line
              key={policy.name}
              type="monotone"
              dataKey={`p${k}`}
              name={policy.name}
              stroke={policyColor(policy.name)}
              strokeWidth={SQUARECB_PATTERN.test(policy.name) ? 3.5 : 1.75}
              dot={false}
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>

      <div className="flex flex-col gap-1">
        <div className="flex items-center justify-between gap-2 text-[11px] text-ink-300">
          <span>mu_t Lagrange multiplier (rectified, no cancellation)</span>
          <span className="font-mono text-ink-400">
            max {data.mu_trajectory.length === 0 ? "n/a" : muMax.toFixed(3)}
          </span>
        </div>
        <ResponsiveContainer width="100%" height={60}>
          <AreaChart data={muRows} margin={{ top: 4, right: 4, bottom: 0, left: 4 }}>
            <XAxis dataKey="t" hide />
            <YAxis hide domain={[0, "auto"]} />
            <Area
              type="monotone"
              dataKey="mu"
              stroke={SKY}
              fill={SKY}
              fillOpacity={0.18}
              strokeWidth={1.5}
              dot={false}
              isAnimationActive={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>

      <div className="flex flex-col gap-2 border-t border-ink-700 pt-3">
        <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-ink-400">
          <span>rounds {data.rounds}</span>
          <span>seed {data.seed}</span>
          <span>risk budget {data.risk_budget}</span>
          <span>n_arms {data.n_arms}</span>
        </div>
        <ul className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-ink-400">
          {data.policies.map((policy) => (
            <li key={policy.name}>
              <span style={{ color: policyColor(policy.name) }}>{policy.name}</span> violation_ratio{" "}
              {policy.violation_ratio.toFixed(3)}
            </li>
          ))}
        </ul>
        <p className="text-[11px] leading-5 text-ink-300">{HONESTY_NOTE}</p>
      </div>
    </div>
  );
}
