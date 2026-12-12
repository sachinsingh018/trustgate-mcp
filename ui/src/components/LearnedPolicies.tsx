// Learned human policies (herd immunity): every human reject and kill switch compiles into a block rule shared by all sessions and agents.
import { useEffect, useState } from "react";
import { api, errorMessage, type LearnedPolicy } from "../api";
import { Badge, ErrorBanner, Hash, Spinner, usePoll } from "./ui";

const RELATIVE_TICK_MS = 15000;

interface LearnedPoliciesProps {
  ledgerTick: number;
  active: boolean;
}

export default function LearnedPolicies({ ledgerTick, active }: LearnedPoliciesProps) {
  // Policies only change when the ledger does, so refresh on ledger ticks instead of polling.
  const policies = usePoll((s) => api.policies(s), null, [ledgerTick], active);
  const now = useNow(RELATIVE_TICK_MS);
  const list = policies.data?.policies ?? [];
  const empty = policies.data !== null && list.length === 0;

  return (
    <section
      aria-labelledby="learned-policies-title"
      className={`rounded-2xl border border-ink-700/70 bg-ink-900/70 ${empty ? "px-5 py-4" : "p-5"}`}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h2 id="learned-policies-title" className="text-[15px] font-semibold tracking-tight text-ink-100">
          Learned Human Policies
        </h2>
        {policies.data ? (
          <span className="rounded-full bg-ink-800 px-2 py-0.5 font-mono text-[11px] text-ink-300">{list.length}</span>
        ) : policies.error === null ? (
          <Spinner />
        ) : null}
        <p className="basis-full text-[13px] leading-5 text-ink-400">
          {empty
            ? "None yet. Reject a held call once and TrustGate blocks it for every agent from then on."
            : "Rejected once, blocked everywhere: each rule applies across all sessions and agents."}
        </p>
      </div>
      {policies.error ? (
        <div className="mt-3">
          <ErrorBanner
            message={errorMessage(policies.error)}
            title="policies unavailable"
            onRetry={policies.reload}
            busy={policies.loading}
          />
        </div>
      ) : null}
      {list.length > 0 ? (
        <ul className="mt-4 flex flex-col gap-2">
          {list.map((p) => (
            <PolicyRow key={p.policy_id} policy={p} now={now} />
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function PolicyRow({ policy: p, now }: { policy: LearnedPolicy; now: number }) {
  const kill = p.kind === "kill_switch";
  const ruleIds = p.rule_ids ?? [];
  const inactive = p.active === false;
  return (
    <li
      className={`rounded-lg border bg-ink-850/50 px-3 py-2.5 ${kill ? "border-threat/40" : "border-ink-700/60"} ${inactive ? "opacity-60" : ""}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={kill ? "threat" : "pause"} mono>
          {kill ? "Kill switch" : "Human-taught"}
        </Badge>
        {inactive ? <Badge tone="muted" mono>inactive</Badge> : null}
        <span className="min-w-0 break-all font-mono text-xs text-ink-100">
          {p.server_id}
          <span className="px-1 text-ink-400">/</span>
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
          <span className="text-[10px] uppercase tracking-wider text-ink-400">rules</span>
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
          <span className="text-[10px] uppercase tracking-wider text-ink-400">receipt</span>
          <Hash value={p.receipt_id} head={10} tail={6} />
        </span>
      </div>
    </li>
  );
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
