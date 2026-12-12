// Shared Mission Control primitives. Panels compose these; do not fork the palette.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { Decision, Severity, ThreatFinding } from "../api";

export type Tone = "safe" | "pause" | "threat" | "signal" | "muted";

const TONE_CLASSES: Record<Tone, string> = {
  safe: "border-safe/40 bg-safe/10 text-safe",
  pause: "border-pause/40 bg-pause/10 text-pause",
  threat: "border-threat/40 bg-threat/10 text-threat",
  signal: "border-signal/40 bg-signal/10 text-signal",
  muted: "border-ink-600 bg-ink-800 text-ink-300",
};

export function toneClasses(tone: Tone): string {
  return TONE_CLASSES[tone];
}

export const DECISION_TONE: Record<Decision, Tone> = {
  allow: "safe",
  block: "threat",
  pause_for_review: "pause",
};

export const DECISION_LABEL: Record<Decision, string> = {
  allow: "ALLOW",
  block: "BLOCK",
  pause_for_review: "PAUSE FOR REVIEW",
};

export const SEVERITY_TONE: Record<Severity, Tone> = {
  low: "muted",
  medium: "pause",
  high: "threat",
  critical: "threat",
};

export function Panel(props: {
  id?: string;
  index: string;
  title: string;
  kicker?: ReactNode;
  actions?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section
      id={props.id}
      className={`relative flex flex-col rounded-xl border border-ink-700 bg-ink-900/80 shadow-[0_0_0_1px_rgb(0_0_0/0.4),0_20px_40px_-20px_rgb(0_0_0/0.8)] backdrop-blur ${props.className ?? ""}`}
    >
      <header className="flex flex-wrap items-center gap-3 border-b border-ink-700 px-4 py-3">
        <span className="font-mono text-[11px] tracking-widest text-ink-400">{props.index}</span>
        <h2 className="text-sm font-semibold uppercase tracking-[0.14em] text-ink-100">{props.title}</h2>
        {props.kicker ? <div className="text-xs text-ink-400">{props.kicker}</div> : null}
        {props.actions ? <div className="ml-auto flex items-center gap-2">{props.actions}</div> : null}
      </header>
      <div className="flex-1 p-4">{props.children}</div>
    </section>
  );
}

export function Badge(props: { tone?: Tone; mono?: boolean; title?: string; children: ReactNode }) {
  return (
    <span
      title={props.title}
      className={`inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium leading-4 ${props.mono ? "font-mono" : ""} ${toneClasses(props.tone ?? "muted")}`}
    >
      {props.children}
    </span>
  );
}

export function FindingBadge({ finding }: { finding: ThreatFinding }) {
  return (
    <Badge tone={SEVERITY_TONE[finding.severity]} mono title={`${finding.source}: ${finding.message}`}>
      {finding.rule_id}
    </Badge>
  );
}

export function StatusDot({ tone }: { tone: Tone }) {
  const color: Record<Tone, string> = {
    safe: "bg-safe text-safe",
    pause: "bg-pause text-pause",
    threat: "bg-threat text-threat",
    signal: "bg-signal text-signal",
    muted: "bg-ink-400 text-ink-400",
  };
  return <span className={`tg-live-dot inline-block h-2 w-2 rounded-full ${color[tone]}`} aria-hidden />;
}

type ButtonVariant = "primary" | "ghost" | "safe" | "threat" | "pause";

const BUTTON_CLASSES: Record<ButtonVariant, string> = {
  primary: "border-signal/50 bg-signal/15 text-signal hover:bg-signal/25",
  ghost: "border-ink-600 bg-ink-800 text-ink-100 hover:border-ink-400",
  safe: "border-safe/50 bg-safe/15 text-safe hover:bg-safe/25",
  threat: "border-threat/50 bg-threat/15 text-threat hover:bg-threat/25",
  pause: "border-pause/50 bg-pause/15 text-pause hover:bg-pause/25",
};

export function Button(props: {
  variant?: ButtonVariant;
  busy?: boolean;
  disabled?: boolean;
  onClick?: () => void;
  title?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      title={props.title}
      onClick={props.onClick}
      disabled={props.disabled || props.busy}
      className={`inline-flex items-center justify-center gap-2 rounded-md border px-3 py-1.5 text-xs font-semibold tracking-wide transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON_CLASSES[props.variant ?? "ghost"]} ${props.className ?? ""}`}
    >
      {props.busy ? <Spinner /> : null}
      {props.children}
    </button>
  );
}

export function Spinner() {
  return (
    <span
      className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent"
      aria-label="loading"
    />
  );
}

/** Monospace hash with middle truncation and copy-to-clipboard. */
export function Hash({ value, head = 10, tail = 6, className }: { value: string; head?: number; tail?: number; className?: string }) {
  const [copied, setCopied] = useState(false);
  const short = value.length > head + tail + 1 ? `${value.slice(0, head)}…${value.slice(-tail)}` : value;
  const copy = useCallback(() => {
    void navigator.clipboard?.writeText(value).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    });
  }, [value]);
  return (
    <button
      type="button"
      onClick={copy}
      title={copied ? "copied" : value}
      className={`font-mono text-[11px] text-ink-300 hover:text-signal ${className ?? ""}`}
    >
      {copied ? "copied" : short}
    </button>
  );
}

export function ErrorBanner({ message, title }: { message: string; title?: string }) {
  return (
    <div role="alert" className="rounded-md border border-threat/50 bg-threat/10 px-3 py-2 text-xs text-threat">
      {title ? <div className="font-semibold uppercase tracking-wider">{title}</div> : null}
      <div className="font-mono">{message}</div>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-6 text-center text-xs text-ink-400">{children}</div>;
}

export function Stat(props: { label: string; value: ReactNode; tone?: Tone; hint?: ReactNode }) {
  const valueTone: Record<Tone, string> = {
    safe: "text-safe",
    pause: "text-pause",
    threat: "text-threat",
    signal: "text-signal",
    muted: "text-ink-100",
  };
  return (
    <div className="flex min-w-0 flex-col">
      <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">{props.label}</span>
      <span className={`font-mono text-lg font-semibold leading-6 ${valueTone[props.tone ?? "muted"]}`}>{props.value}</span>
      {props.hint ? <span className="truncate text-[10px] text-ink-400">{props.hint}</span> : null}
    </div>
  );
}

/** Polls `load` every `intervalMs` (and when `deps` change). Aborts in-flight calls on unmount. */
export function usePoll<T>(
  load: (signal: AbortSignal) => Promise<T>,
  intervalMs: number | null,
  deps: readonly unknown[] = [],
): { data: T | null; error: unknown; loading: boolean; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    const ctrl = new AbortController();
    let timer: number | undefined;
    const run = async () => {
      setLoading(true);
      try {
        const value = await loadRef.current(ctrl.signal);
        if (!ctrl.signal.aborted) {
          setData(value);
          setError(null);
        }
      } catch (err) {
        if (!ctrl.signal.aborted) setError(err);
      } finally {
        if (!ctrl.signal.aborted) {
          setLoading(false);
          if (intervalMs !== null) timer = window.setTimeout(run, intervalMs);
        }
      }
    };
    void run();
    return () => {
      ctrl.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, nonce, ...deps]);

  return { data, error, loading, reload: useCallback(() => setNonce((n) => n + 1), []) };
}

export function pct(value: number, digits = 1): string {
  return `${(value * 100).toFixed(digits)}%`;
}
