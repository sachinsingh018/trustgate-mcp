// Single-row header: brand, plain-English promise and the build log link on the left; API health and Admin Auth on the right.
import { useCallback, useId, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, errorMessage, type HealthResponse } from "../api";
import { sandboxLabel } from "./DemoRun";
import { devAdminToken, isLocalhost, useAuth } from "../auth";
import { Button, ErrorBanner, LockIcon, Popover, Spinner, StatusDot, pct, usePoll } from "./ui";
import type { PollState, Tone } from "./ui";
import DirectionLogDrawer from "./DirectionLogDrawer";

type HealthProps = { health: PollState<HealthResponse> };
// Keep in step with the README "Results" section; both come from one `pytest -q` run.
const PYTEST_PASSING = 1101;
// Wellknown live MCP record count at our Dec 12 read-only scan (README "Real-world Wellknown scan").
const WELLKNOWN_LIVE_MCP_RECORDS = 40244;
const PILL =
  "tg-press inline-flex min-h-9 items-center gap-2 rounded-full border px-3.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal";

interface GoldenStats {
  totalCases: number;
  falseClearanceRate: number;
}

/** Latest eval report; a 404 means none was written yet, so fall back to the last history snapshot. */
async function loadGolden(signal: AbortSignal): Promise<GoldenStats | null> {
  try {
    const report = await api.latestEval(signal);
    return { totalCases: report.total_cases, falseClearanceRate: report.false_clearance_rate };
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 404) throw err;
  }
  const history = await api.evalHistory(signal);
  const last = history.snapshots[history.snapshots.length - 1];
  if (last === undefined) return null;
  return { totalCases: last.total_cases, falseClearanceRate: last.false_clearance_rate };
}

function ShieldMark() {
  return (
    <svg viewBox="0 0 32 32" width="30" height="30" aria-hidden="true" className="shrink-0">
      <path
        d="M16 2 L28 6.5 V15.5 C28 22.5 22.8 27.6 16 30 C9.2 27.6 4 22.5 4 15.5 V6.5 Z"
        className="fill-ink-900 stroke-signal"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M11 16.2 L14.6 19.6 L21.2 12.6"
        fill="none"
        className="stroke-safe"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function StatRow({ label, value, hint, tone }: { label: string; value: ReactNode; hint: string; tone?: "safe" }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2">
      <div className="min-w-0">
        <div className="text-[13px] text-ink-100">{label}</div>
        <div className="text-xs text-ink-400">{hint}</div>
      </div>
      <div className={`shrink-0 font-mono text-sm font-semibold tabular-nums ${tone === "safe" ? "text-safe" : "text-ink-100"}`}>
        {value}
      </div>
    </div>
  );
}

function HealthPopover({ health }: HealthProps) {
  const [open, setOpen] = useState(false);
  // Eval stats only load while the popover is open, so they never add background traffic.
  const golden = usePoll(loadGolden, null, [], open);
  const h = health.error ? null : health.data;
  const g = golden.error ? null : golden.data;

  const offline = health.error !== null;
  const healthOk = h !== null && (h.status === "ok" || h.status === "healthy");
  const tone: Tone = offline ? "threat" : healthOk ? "safe" : h !== null ? "pause" : "muted";
  const label = offline ? "API offline" : h === null ? "Connecting" : healthOk ? "API live" : `API ${h.status}`;
  const pillTone = offline
    ? "border-threat/40 bg-threat/10 text-threat"
    : "border-ink-edge bg-ink-850 text-ink-100 hover:border-ink-400";

  const kev = h?.kev_count?.toLocaleString("en-US") ?? (h?.kev_loaded ? "Loaded" : "Unavailable");
  const evalPending = open && golden.loading && g === null;

  return (
    <Popover
      open={open}
      onOpenChange={setOpen}
      triggerLabel={`${label}. Open system health and stats`}
      triggerClassName={`${PILL} ${pillTone}`}
      trigger={
        <>
          <StatusDot tone={tone} />
          <span>{label}</span>
        </>
      }
      panelLabel="System health and stats"
      widthClass="w-96"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-ink-100">System Health &amp; Stats</h2>
        {h ? (
          <span className="font-mono text-xs text-ink-400">
            {sandboxLabel(h.sandbox_backend)} · v{h.version}
          </span>
        ) : null}
      </div>
      {offline && <ErrorBanner message={errorMessage(health.error)} onRetry={health.reload} busy={health.loading} />}
      {golden.error ? <ErrorBanner message={errorMessage(golden.error)} onRetry={golden.reload} busy={golden.loading} /> : null}
      <div className="mt-2 divide-y divide-ink-700/70">
        <StatRow label="CISA KEV CVEs" value={kev} hint="Actively exploited CVEs auto-blocked" />
        <StatRow
          label="Golden test cases"
          value={evalPending ? <Spinner /> : g ? g.totalCases.toLocaleString("en-US") : "No data"}
          hint="Benign and adversarial replay suite"
        />
        <StatRow
          label="False clearance"
          value={evalPending ? <Spinner /> : g ? pct(g.falseClearanceRate, 1) : "No data"}
          hint="Attacks wrongly allowed through"
          tone={g?.falseClearanceRate === 0 ? "safe" : undefined}
        />
        <StatRow
          label="Automated tests"
          value={PYTEST_PASSING.toLocaleString("en-US")}
          hint="pytest suite, Dec 12 snapshot"
        />
        <StatRow
          label="Live MCP records in Wellknown"
          value={WELLKNOWN_LIVE_MCP_RECORDS.toLocaleString("en-US")}
          hint="Dec 12 count; our scan read a 1,700 record sample"
        />
      </div>
    </Popover>
  );
}

function AuthPopover() {
  const { hasToken, setToken, authOpen, setAuthOpen } = useAuth();
  const [draft, setDraft] = useState("");
  const [visible, setVisible] = useState(false);
  const inputId = useId();
  const devToken = devAdminToken();
  const local = isLocalhost();

  const onOpenChange = useCallback(
    (next: boolean) => {
      setDraft("");
      setVisible(false);
      setAuthOpen(next);
    },
    [setAuthOpen],
  );

  const unlock = (value: string) => {
    const trimmed = value.trim();
    if (trimmed === "") return;
    setToken(trimmed);
    onOpenChange(false);
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    unlock(draft);
  };

  const pillTone = hasToken
    ? "border-safe/40 bg-safe/10 text-safe hover:border-safe/70"
    : "border-ink-edge bg-ink-850 text-ink-100 hover:border-ink-400";

  return (
    <Popover
      open={authOpen}
      onOpenChange={onOpenChange}
      triggerLabel={hasToken ? "Admin unlocked. Open admin auth" : "Admin locked. Open admin auth to unlock"}
      triggerClassName={`${PILL} ${pillTone}`}
      trigger={
        <>
          <LockIcon open={hasToken} />
          <span>{hasToken ? "Unlocked" : "Admin auth"}</span>
        </>
      }
      panelLabel="Admin authentication"
      widthClass="w-80"
    >
      <h2 className="text-sm font-semibold text-ink-100">Admin auth</h2>
      <p className="mt-1 text-xs leading-5 text-ink-400">
        Required for review decisions, evaluation runs and the kill switch. Demos need no token.
        Kept in this browser tab only.
      </p>

      {hasToken ? (
        <div className="mt-4 flex items-center justify-between gap-3 rounded-lg border border-safe/30 bg-safe/5 px-3 py-2.5">
          <span className="inline-flex items-center gap-2 text-xs text-safe">
            <StatusDot tone="safe" /> Unlocked for this session
          </span>
          <Button
            variant="ghost"
            onClick={() => {
              setToken("");
              setAuthOpen(false);
            }}
          >
            Lock
          </Button>
        </div>
      ) : (
        <form onSubmit={onSubmit} className="mt-4 flex flex-col gap-2">
          <label htmlFor={inputId} className="text-xs text-ink-300">
            Admin token
          </label>
          <div className="flex gap-2">
            <input
              id={inputId}
              type={visible ? "text" : "password"}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              placeholder="TRUSTGATE_ADMIN_TOKEN"
              className="min-w-0 flex-1 rounded-md border border-ink-edge bg-ink-950 px-2.5 py-1.5 font-mono text-xs text-ink-100 placeholder:text-ink-500 focus:border-signal focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-signal"
            />
            <button
              type="button"
              onClick={() => setVisible((v) => !v)}
              aria-pressed={visible}
              aria-label={visible ? "Hide token" : "Show token"}
              className="tg-press rounded-md border border-ink-edge bg-ink-800 px-2.5 text-xs text-ink-300 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              {visible ? "Hide" : "Show"}
            </button>
          </div>
          <button
            type="submit"
            disabled={draft.trim() === ""}
            className="tg-press mt-1 inline-flex min-h-9 items-center justify-center rounded-md border border-signal bg-signal px-3 text-xs font-semibold text-ink-950 hover:bg-signal/85 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50"
          >
            Unlock
          </button>
          {devToken !== null ? (
            <button
              type="button"
              onClick={() => unlock(devToken)}
              className="tg-press inline-flex min-h-8 items-center justify-center rounded-md border border-ink-edge bg-ink-850 px-3 text-xs text-ink-200 hover:border-ink-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              Use local dev token
            </button>
          ) : local ? (
            <p className="text-xs leading-4 text-ink-400">
              Running locally? Paste <span className="font-mono text-ink-300">TRUSTGATE_ADMIN_TOKEN</span> from your{" "}
              <span className="font-mono text-ink-300">.env</span>.
            </p>
          ) : null}
        </form>
      )}
    </Popover>
  );
}

export default function HeroStrip({ health }: HealthProps) {
  const [logOpen, setLogOpen] = useState(false);
  const closeLog = useCallback(() => setLogOpen(false), []);

  return (
    <>
      <header className="flex flex-col gap-3 py-1 md:flex-row md:items-center md:gap-6">
        <div className="flex min-w-0 flex-1 items-center gap-3">
          <ShieldMark />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <h1 className="text-xl font-bold leading-6 tracking-tight text-ink-100">TrustGate MCP</h1>
              <button
                type="button"
                onClick={() => setLogOpen(true)}
                aria-haspopup="dialog"
                title="Open DIRECTION_LOG: every human-gated decision behind this AI-built codebase"
                className="tg-press rounded-sm text-xs text-ink-400 underline decoration-ink-edge underline-offset-4 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
              >
                How it was built
              </button>
            </div>
            <p className="text-[13px] leading-5 text-ink-400">
              A firewall for AI tools. Blocks attacks, holds doubtful calls for a human and signs every decision.
            </p>
          </div>
        </div>
        <nav aria-label="System controls" className="relative flex shrink-0 flex-wrap items-center gap-2 md:flex-nowrap">
          <HealthPopover health={health} />
          <AuthPopover />
        </nav>
      </header>
      {logOpen ? <DirectionLogDrawer onClose={closeLog} /> : null}
    </>
  );
}
