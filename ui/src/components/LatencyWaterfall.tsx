import type { StageTimingsMs } from "../api";

type StageKey = Exclude<keyof StageTimingsMs, "total_ms" | "llm_checker_ms">;

const STAGES: readonly { key: StageKey; label: string; color: string }[] = [
  { key: "wellknown_ms", label: "wellknown", color: "bg-signal" },
  { key: "owasp_rules_ms", label: "OWASP rules", color: "bg-pause" },
  { key: "squarecb_ms", label: "SquareCB", color: "bg-violet-400" },
  { key: "sandbox_ms", label: "sandbox", color: "bg-safe" },
  { key: "receipt_sign_ms", label: "receipt sign", color: "bg-fuchsia-400" },
];

const OTHER_COLOR = "bg-ink-600";

interface Segment {
  key: string;
  label: string;
  color: string;
  value: number;
}

/** Non-negative finite milliseconds; anything else counts as zero. */
function ms(value: number): number {
  return Number.isFinite(value) && value > 0 ? value : 0;
}

/** Stacked horizontal bar of per-stage latency scaled to total_ms. Pure CSS, no chart library. */
export default function LatencyWaterfall({ timings, className }: { timings: StageTimingsMs; className?: string }) {
  const total = ms(timings.total_ms);
  const stages: Segment[] = STAGES.map((stage) => ({
    key: stage.key,
    label: stage.label,
    color: stage.color,
    value: ms(timings[stage.key]),
  }));
  const llmMs = timings.llm_checker_ms;
  if (typeof llmMs === "number" && Number.isFinite(llmMs)) {
    stages.push({ key: "llm_checker_ms", label: "LLM checker", color: "bg-amber-300", value: ms(llmMs) });
  }
  const attributed = stages.reduce((sum, stage) => sum + stage.value, 0);
  const other = Math.max(total - attributed, 0);
  const segments = other > 0 ? [...stages, { key: "other", label: "other", color: OTHER_COLOR, value: other }] : stages;
  // Scale to total_ms; widen only if the stages overran it, so the bar never spills.
  const scale = Math.max(total, attributed);
  const widthPct = (value: number) => (scale > 0 ? (value / scale) * 100 : 0);

  return (
    <div className={`space-y-2 ${className ?? ""}`}>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">Latency waterfall</span>
        <span className="font-mono text-xs text-ink-100">{total.toFixed(2)} ms total</span>
      </div>
      <div className="flex h-5 w-full overflow-hidden rounded-md border border-ink-700 bg-ink-950">
        {segments.map((segment) => {
          const width = widthPct(segment.value);
          return (
            <div
              key={segment.key}
              title={`${segment.label}: ${segment.value.toFixed(2)} ms`}
              className={`${segment.color} flex min-w-0 items-center overflow-hidden`}
              style={{ width: `${width}%` }}
            >
              {width >= 12 ? (
                <span className="truncate px-1 font-mono text-[10px] font-semibold text-ink-950">
                  {segment.value.toFixed(2)}
                </span>
              ) : null}
            </div>
          );
        })}
      </div>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-ink-300">
        {segments.map((segment) => (
          <li key={segment.key} className="flex items-center gap-1.5">
            <span className={`inline-block h-2 w-2 rounded-sm ${segment.color}`} aria-hidden />
            <span>{segment.label}</span>
            <span className="font-mono text-ink-100">{segment.value.toFixed(2)} ms</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
