import type { ReactNode } from "react";
import type { OriginCheckStatus, VaultTrace } from "../api";
import { Badge, type Tone } from "./ui";

const ORIGIN_STATUS: Record<OriginCheckStatus, { label: string; tone: Tone }> = {
  allowed: { label: "allowed", tone: "safe" },
  refused: { label: "refused", tone: "threat" },
  not_requested: { label: "not_requested", tone: "muted" },
};

const TOP_ACCENT: Record<Tone, string> = {
  safe: "border-t-safe",
  pause: "border-t-pause",
  threat: "border-t-threat",
  signal: "border-t-signal",
  muted: "border-t-ink-500",
};

/** Secret vault trace: what the tool saw, the host-proxy origin decision, and the canary leak scan. Never shows a raw secret. */
export default function VaultTracePanel({ trace, className }: { trace: VaultTrace; className?: string }) {
  const origin = ORIGIN_STATUS[trace.origin_check_status];
  const leaked = trace.canary_bytes_leaked ?? 0;

  return (
    <div className={`grid grid-cols-1 gap-3 sm:grid-cols-3 ${className ?? ""}`}>
      <Column step="01" title="Tool Sees" accent="signal">
        <div className="break-all rounded border border-signal/30 bg-signal/5 px-2 py-1 font-mono text-xs text-signal">
          {trace.tool_visible_handle}
        </div>
        <p className="mt-2 text-[11px] leading-4 text-ink-400">
          Opaque handle only. Host proxy injects credentials.
        </p>
      </Column>
      <Column step="02" title="Origin Check" accent={origin.tone}>
        <Badge tone={origin.tone} mono>
          {origin.label}
        </Badge>
        <div className="mt-2 break-all font-mono text-[11px] text-ink-300">target: {trace.target_origin ?? "none"}</div>
      </Column>
      <Column step="03" title="Canary Scan" accent={leaked === 0 ? "safe" : "threat"}>
        {leaked === 0 ? (
          <>
            <Badge tone="safe" mono>
              clean
            </Badge>
            <div className="mt-2 font-mono text-xs font-semibold tabular-nums text-safe">0 bytes leaked</div>
          </>
        ) : (
          <>
            <Badge tone="threat" mono>
              caught
            </Badge>
            <div className="mt-2 font-mono text-xs font-semibold tabular-nums text-threat">
              {leaked} canary bytes caught and withheld
            </div>
          </>
        )}
      </Column>
    </div>
  );
}

function Column({
  step,
  title,
  accent,
  children,
}: {
  step: string;
  title: string;
  accent: Tone;
  children: ReactNode;
}) {
  return (
    <div className={`min-w-0 rounded-lg border border-ink-700 border-t-2 bg-ink-850 p-3 ${TOP_ACCENT[accent]}`}>
      <div className="mb-2 flex items-center gap-1.5">
        <span className="font-mono text-[10px] text-ink-400">{step}</span>
        <span className="text-[13px] font-medium text-ink-200">{title}</span>
      </div>
      {children}
    </div>
  );
}
