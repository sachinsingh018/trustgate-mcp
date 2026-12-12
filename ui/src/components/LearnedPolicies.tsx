// Learned human policies (herd immunity): every human reject and kill switch compiles into a block rule shared by all sessions and agents.
import { useEffect, useState, type ReactNode } from "react";
import { api, errorMessage, type LearnedPolicy } from "../api";
import { Badge, Empty, ErrorBanner, Hash, Spinner, usePoll } from "./ui";

const POLL_MS = 5000;
const RELATIVE_TICK_MS = 15000;

interface LearnedPoliciesProps {
  ledgerTick: number;
}

export default function LearnedPolicies({ ledgerTick }: LearnedPoliciesProps) {
  const policies = usePoll((s) => api.policies(s), POLL_MS, [ledgerTick]);
  const now = useNow(RELATIVE_TICK_MS);
  const list = policies.data?.policies ?? [];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <SectionLabel>Learned Human Policies (Herd Immunity)</SectionLabel>
        {policies.data ? <Badge tone="muted" mono>{list.length} compiled</Badge> : null}
      </div>
      <p className="text-[11px] text-ink-400">
        Rejected once, blocked everywhere: applies across all sessions and agents.
      </p>
      {policies.error ? <ErrorBanner message={errorMessage(policies.error)} title="policies unavailable" /> : null}
      {policies.data === null && policies.error === null ? (
        <div className="flex items-center gap-2 text-xs text-ink-400">
          <Spinner /> loading policies
        </div>
      ) : null}
      {policies.data && list.length === 0 ? (
        <Empty>No learned policies yet. Reject a flagged case or fire a kill switch to teach the gateway.</Empty>
      ) : null}
      {list.length > 0 ? (
        <ul className="tg-scroll flex max-h-[280px] flex-col gap-2 overflow-y-auto pr-1">
          {list.map((p) => (
            <PolicyRow key={p.policy_id} policy={p} now={now} />
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function PolicyRow({ policy: p, now }: { policy: LearnedPolicy; now: number }) {
  const kill = p.kind === "kill_switch";
  const ruleIds = p.rule_ids ?? [];
  const inactive = p.active === false;
  return (
    <li
      className={`rounded-md border bg-ink-850 px-3 py-2 ${kill ? "border-threat/50" : "border-ink-700"} ${inactive ? "opacity-60" : ""}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={kill ? "threat" : "pause"} mono>
          {kill ? "Kill switch" : "Human-taught"}
        </Badge>
        {inactive ? <Badge tone="muted" mono>inactive</Badge> : null}
        <span className="min-w-0 break-all font-mono text-xs text-ink-100">
          {p.server_id}
          <span className="px-1 text-ink-500">/</span>
          <span className="text-signal">{p.tool_name ?? "all tools"}</span>
        </span>
        <time dateTime={p.created_at} title={p.created_at} className="ml-auto font-mono text-[11px] text-ink-400">
          {relativeTime(p.created_at, now)}
        </time>
      </div>
      <p className="mt-1 truncate text-xs text-ink-300" title={p.reason}>
        {p.reason}
      </p>
      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11px] text-ink-400">
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] uppercase tracking-wider text-ink-500">rules</span>
          {ruleIds.length > 0 ? (
            ruleIds.map((r) => (
              <Badge key={r} tone="muted" mono>
                {r}
              </Badge>
            ))
          ) : (
            <span>any rule</span>
          )}
        </span>
        <span>
          by <span className="text-ink-300">{p.reviewer}</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="text-[10px] uppercase tracking-wider text-ink-500">receipt</span>
          <Hash value={p.receipt_id} head={10} tail={6} />
        </span>
      </div>
    </li>
  );
}

function SectionLabel({ children }: { children: ReactNode }) {
  return <h3 className="text-[11px] font-semibold uppercase tracking-[0.16em] text-ink-300">{children}</h3>;
}

function useNow(intervalMs: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

function relativeTime(iso: string, now: number): string {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const s = Math.max(0, Math.floor((now - t) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}
