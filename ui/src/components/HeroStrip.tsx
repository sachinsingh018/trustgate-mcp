// Top telemetry strip: brand and value proposition, live backend health, golden eval stats, admin token field.
import { useCallback, useId, useState } from "react";
import { api, ApiError, errorMessage } from "../api";
import { Badge, Spinner, Stat, StatusDot, pct, usePoll } from "./ui";
import type { Tone } from "./ui";
import DirectionLogDrawer from "./DirectionLogDrawer";

interface GoldenStats {
  totalCases: number;
  falseClearanceRate: number;
  source: "latest" | "history";
}

/** Latest eval report. A 404 means no report was written yet, so fall back to the last history snapshot. */
async function loadGolden(signal: AbortSignal): Promise<GoldenStats | null> {
  try {
    const report = await api.latestEval(signal);
    return { totalCases: report.total_cases, falseClearanceRate: report.false_clearance_rate, source: "latest" };
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 404) throw err;
  }
  const history = await api.evalHistory(signal);
  const last = history.snapshots[history.snapshots.length - 1];
  if (last === undefined) return null;
  return { totalCases: last.total_cases, falseClearanceRate: last.false_clearance_rate, source: "history" };
}

function ShieldMark() {
  return (
    <svg viewBox="0 0 32 32" width="34" height="34" aria-hidden="true" className="shrink-0">
      <defs>
        <linearGradient id="tg-shield-stroke" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#38bdf8" />
          <stop offset="1" stopColor="#10b981" />
        </linearGradient>
      </defs>
      <path
        d="M16 2 L28 6.5 V15.5 C28 22.5 22.8 27.6 16 30 C9.2 27.6 4 22.5 4 15.5 V6.5 Z"
        fill="#0b111c"
        stroke="url(#tg-shield-stroke)"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M11 16.2 L14.6 19.6 L21.2 12.6"
        fill="none"
        stroke="#10b981"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function AdminTokenField({ token, onTokenChange }: { token: string; onTokenChange: (t: string) => void }) {
  const [visible, setVisible] = useState(false);
  const inputId = useId();
  const hasToken = token.trim().length > 0;
  const setupHint = import.meta.env.DEV
    ? "Local demo: set VITE_DEMO_ADMIN_TOKEN in ui/.env.local or paste TRUSTGATE_ADMIN_TOKEN"
    : "Paste TRUSTGATE_ADMIN_TOKEN to enable admin actions";

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={inputId} className="text-[10px] uppercase tracking-[0.16em] text-ink-400">
          Admin token
        </label>
        <span className={`inline-flex items-center gap-1.5 text-[10px] ${hasToken ? "text-safe" : "text-pause"}`}>
          <StatusDot tone={hasToken ? "safe" : "pause"} />
          {hasToken ? "set" : "not set"}
        </span>
      </div>
      <div className="flex items-stretch gap-1.5">
        <input
          id={inputId}
          type={visible ? "text" : "password"}
          value={token}
          onChange={(e) => onTokenChange(e.target.value)}
          autoComplete="off"
          spellCheck={false}
          placeholder="TRUSTGATE_ADMIN_TOKEN"
          className="min-w-0 flex-1 rounded-md border border-ink-700 bg-ink-950 px-2 py-1 font-mono text-[11px] text-ink-100 placeholder:text-ink-600 focus:border-signal focus:outline-none"
        />
        <button
          type="button"
          onClick={() => setVisible((v) => !v)}
          aria-pressed={visible}
          className="rounded-md border border-ink-700 bg-ink-800 px-2 text-[10px] uppercase tracking-wider text-ink-300 hover:border-ink-600 hover:text-ink-100"
        >
          {visible ? "Hide" : "Show"}
        </button>
      </div>
      <p className="text-[10px] leading-4 text-ink-400">
        Kept in this browser session only. Sent as <span className="font-mono">Authorization: Bearer</span> for admin POSTs.
      </p>
      <p className="text-[10px] leading-4 text-ink-600">{setupHint}</p>
    </div>
  );
}

export default function HeroStrip({ token, onTokenChange }: { token: string; onTokenChange: (t: string) => void }) {
  const health = usePoll(api.health, 10000);
  const [logOpen, setLogOpen] = useState(false);
  const closeLog = useCallback(() => setLogOpen(false), []);
  const golden = usePoll(loadGolden, 30000);
  const h = health.data;
  const g = golden.data;

  const offline = health.error !== null;
  const healthOk = h !== null && (h.status === "ok" || h.status === "healthy");
  const dotTone: Tone = offline ? "threat" : healthOk ? "safe" : h !== null ? "pause" : "muted";
  const statusText = offline ? "API offline" : h === null ? "Connecting" : healthOk ? "API live" : `API ${h.status}`;

  const kevValue = h && h.kev_count != null ? h.kev_count.toLocaleString("en-US") : "n/a";
  const kevHint = h ? (h.kev_loaded ? "catalog loaded" : "catalog not loaded") : undefined;

  const goldenValue = g ? g.totalCases.toLocaleString("en-US") : golden.loading ? <Spinner /> : "n/a";
  let goldenHint: string | undefined;
  if (golden.error !== null) goldenHint = "eval status unavailable";
  else if (g === null && !golden.loading) goldenHint = "no eval run yet";
  else if (g) goldenHint = g.source === "latest" ? "latest eval report" : "last eval snapshot";

  return (
    <>
    <header
      aria-label="TrustGate telemetry strip"
      className="relative overflow-hidden border-b border-ink-700 bg-gradient-to-b from-ink-850 to-ink-950"
    >
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-signal/60 to-transparent" />
      <div className="mx-auto flex max-w-[1600px] flex-col gap-4 px-4 py-4 sm:px-6 xl:flex-row xl:items-center xl:gap-6">
        <div className="flex min-w-0 items-center gap-3 xl:max-w-md xl:shrink-0">
          <ShieldMark />
          <div className="flex min-w-0 flex-col">
            <span className="text-[10px] uppercase tracking-[0.22em] text-signal">Mission Control</span>
            <h1 className="text-base font-semibold tracking-tight text-ink-100">TrustGate MCP</h1>
            <p className="text-xs leading-5 text-ink-300">
              Zero-trust firewall between your agent and <span className="font-mono text-ink-100">120,770</span> unvetted MCP
              servers. <span className="text-threat">Blocks</span>, <span className="text-pause">pauses for humans</span>,{" "}
              <span className="text-safe">signs every verdict</span>.
            </p>
            <button
              type="button"
              onClick={() => setLogOpen(true)}
              aria-haspopup="dialog"
              title="Open the DIRECTION_LOG timeline of human-gated decisions"
              className="inline-flex w-fit items-center gap-1.5 rounded-full border border-safe/40 bg-safe/10 px-2.5 py-1 text-[11px] font-semibold text-safe hover:border-safe/70 hover:bg-safe/20 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              100% AI-Built Under Human Gates
            </button>
          </div>
        </div>

        <div className="flex min-w-0 flex-1 flex-wrap items-start gap-x-6 gap-y-3">
          <div className="flex min-w-0 flex-col gap-1">
            <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">Live backend</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className="inline-flex items-center gap-1.5 font-mono text-xs text-ink-100"
                title={offline ? errorMessage(health.error) : undefined}
              >
                <StatusDot tone={dotTone} />
                <span className={offline ? "text-threat" : undefined}>{statusText}</span>
              </span>
              {h ? (
                <>
                  <Badge tone="signal" mono title="sandbox backend">
                    {h.sandbox_backend}
                  </Badge>
                  <Badge tone="muted" mono title="API version">
                    v{h.version}
                  </Badge>
                </>
              ) : null}
            </div>
          </div>

          <Stat label="CISA KEV" value={kevValue} tone="signal" hint={kevHint} />

          <Stat
            label="Golden cases"
            value={goldenValue}
            tone="muted"
            hint={
              golden.error !== null ? (
                <span className="text-threat" title={errorMessage(golden.error)}>
                  {goldenHint}
                </span>
              ) : (
                goldenHint
              )
            }
          />

          <Stat
            label="False clearance"
            value={g ? pct(g.falseClearanceRate, 1) : "n/a"}
            tone={g ? (g.falseClearanceRate === 0 ? "safe" : "threat") : "muted"}
            hint="golden set, adversarial"
          />

          <Stat label="Pytest (snapshot)" value="955+" tone="muted" hint="Dec 11 2026 snapshot" />

          <div className="flex min-w-0 flex-col gap-1">
            <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">
              Wellknown index, Dec 11 2026 snapshot
            </span>
            <Badge tone="signal" mono title="Wellknown index, Dec 11 2026 snapshot: 500 of 120,770 records, 35.9% live">
              0.41% verified owners
            </Badge>
            <span className="truncate text-[10px] text-ink-400">500 of 120,770 records, 35.9% live</span>
          </div>
        </div>

        <div className="min-w-0 xl:w-72 xl:shrink-0 xl:border-l xl:border-ink-700 xl:pl-6">
          <AdminTokenField token={token} onTokenChange={onTokenChange} />
        </div>
      </div>
    </header>
    {logOpen ? <DirectionLogDrawer onClose={closeLog} /> : null}
    </>
  );
}
