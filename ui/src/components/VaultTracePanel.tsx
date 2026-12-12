import type { ReactNode } from "react";
import type { OriginCheckStatus, VaultTrace } from "../api";
import { Badge, type Tone } from "./ui";

const ORIGIN_STATUS: Record<OriginCheckStatus, { label: string; tone: Tone }> = {
  allowed: { label: "allowed", tone: "safe" },
  refused: { label: "refused", tone: "threat" },
  not_requested: { label: "not_requested", tone: "muted" },
};

/** Secret vault trace: what the tool saw, the host-proxy origin decision, and the canary leak scan. Never shows a raw secret. */
export default function VaultTracePanel({ trace, className }: { trace: VaultTrace; className?: string }) {
  const origin = ORIGIN_STATUS[trace.origin_check_status];
  const leaked = trace.canary_bytes_leaked ?? 0;

  return (
    <div className={`grid grid-cols-1 gap-3 md:grid-cols-3 ${className ?? ""}`}>
      <Column title="Tool Sees (Opaque Handle)">
        <div className="break-all font-mono text-xs text-signal">{trace.tool_visible_handle}</div>
        <p className="mt-2 text-[11px] leading-4 text-ink-400">
          The tool only ever holds this handle. The host proxy injects the credential.
        </p>
      </Column>
      <Column title="Host-Proxy Origin Check">
        <Badge tone={origin.tone} mono>
          {origin.label}
        </Badge>
        <div className="mt-2 break-all font-mono text-[11px] text-ink-300">target: {trace.target_origin ?? "none"}</div>
      </Column>
      <Column title="Canary Leak Scan">
        {leaked === 0 ? (
          <>
            <Badge tone="safe" mono>
              clean
            </Badge>
            <div className="mt-2 font-mono text-[11px] text-safe">0 bytes leaked</div>
          </>
        ) : (
          <div className="font-mono text-sm font-semibold text-threat">
            {leaked} canary bytes caught and withheld
          </div>
        )}
      </Column>
    </div>
  );
}

function Column({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-ink-700 bg-ink-850 p-3">
      <div className="mb-2 text-[10px] uppercase tracking-[0.16em] text-ink-400">{title}</div>
      {children}
    </div>
  );
}
