import { useState } from "react";
import type { StageTimingsMs } from "../api";

type StageKey = Exclude<keyof StageTimingsMs, "total_ms" | "llm_checker_ms">;

const STAGES: readonly { key: StageKey; label: string; color: string }[] = [
  { key: "wellknown_ms", label: "wellknown", color: "bg-signal" },
  { key: "owasp_rules_ms", label: "OWASP rules", color: "bg-pause" },
  { key: "squarecb_ms", label: "SquareCB", color: "bg-violet-400" },
  { key: "sandbox_ms", label: "sandbox", color: "bg-safe" },
  { key: "receipt_sign_ms", label: "receipt sign", color: "bg-fuchsia-400" },
];

const OTHER_COLOR = "bg-ink-500";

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
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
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
    <div className={`space-y-2.5 ${className ?? ""}`}>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] font-medium text-ink-200">Where the time went</span>
        <span className="font-mono text-xs tabular-nums text-ink-100">{total.toFixed(2)} ms total</span>
      </div>
      <div
        className="tg-track-3d flex h-7 w-full divide-x divide-ink-950/60 overflow-hidden rounded-md border border-ink-700 bg-ink-950"
        onMouseLeave={() => setHoveredKey(null)}
      >
        {segments.map((segment) => {
          const width = widthPct(segment.value);
          const dimmed = hoveredKey !== null && hoveredKey !== segment.key;
          return (
            <div
              key={segment.key}
              title={`${segment.label}: ${segment.value.toFixed(2)} ms`}
              onMouseEnter={() => setHoveredKey(segment.key)}
              className={`${segment.color} tg-bar-3d flex items-center overflow-hidden transition-opacity duration-150 ${
                segment.value > 0 ? "min-w-[8px]" : "min-w-0"
              } ${dimmed ? "opacity-45" : "opacity-100"}`}
              style={{ width: `${width}%` }}
            >
              {width >= 12 ? (
                <span className="truncate px-1.5 font-mono text-xs font-semibold tabular-nums text-ink-950">
                  {segment.value.toFixed(2)}
                </span>
              ) : null}
            </div>
          );
        })}
      </div>
      <ul className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs text-ink-300 sm:grid-cols-3">
        {segments.map((segment) => {
          const share = scale > 0 ? Math.round((segment.value / scale) * 100) : 0;
          const active = hoveredKey === segment.key;
          return (
            <li
              key={segment.key}
              onMouseEnter={() => setHoveredKey(segment.key)}
              onMouseLeave={() => setHoveredKey(null)}
              className={`flex items-center gap-1.5 rounded px-1 py-0.5 transition-colors duration-150 ${
                active ? "bg-ink-800 text-ink-100" : ""
              }`}
            >
              <span className={`inline-block h-2 w-2 shrink-0 rounded-sm ${segment.color}`} aria-hidden />
              <span className="truncate">{segment.label}</span>
              <span className="ml-auto font-mono tabular-nums text-ink-100">{segment.value.toFixed(2)} ms</span>
              <span className="font-mono text-xs tabular-nums text-ink-400">{share}%</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
