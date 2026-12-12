// Shared Mission Control primitives. Panels compose these; do not fork the palette.
import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { useAuth } from "../auth";
import { ApiError, errorMessage, type Decision, type Severity, type ThreatFinding } from "../api";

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

/** Calm content card: plain-English title and one-line subtitle, generous padding. */
export function Panel(props: {
  id?: string;
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  className?: string;
  bodyClassName?: string;
  children: ReactNode;
}) {
  const headingId = props.id ? `${props.id}-title` : undefined;
  return (
    <section
      id={props.id}
      aria-labelledby={headingId}
      className={`flex min-w-0 flex-col rounded-2xl border border-ink-700/70 bg-ink-900/70 ${props.className ?? ""}`}
    >
      <header className="flex items-start gap-4 px-5 pt-5">
        <div className="min-w-0 flex-1">
          <h2 id={headingId} className="text-[15px] font-semibold tracking-tight text-ink-100">
            {props.title}
          </h2>
          {props.subtitle ? <p className="mt-1 text-[13px] leading-5 text-ink-400">{props.subtitle}</p> : null}
        </div>
        {props.actions ? <div className="flex shrink-0 items-center gap-2">{props.actions}</div> : null}
      </header>
      <div className={`flex-1 p-5 ${props.bodyClassName ?? ""}`}>{props.children}</div>
    </section>
  );
}

/** Small uppercase section label used inside panels. */
export function SectionLabel({ children, id }: { children: ReactNode; id?: string }) {
  return (
    <h3 id={id} className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-300">
      {children}
    </h3>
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

type ButtonVariant = "primary" | "secondary" | "ghost" | "safe" | "threat" | "pause";

const BUTTON_CLASSES: Record<ButtonVariant, string> = {
  primary: "border-signal bg-signal text-ink-950 hover:bg-signal/85",
  secondary: "border-signal/40 bg-signal/10 text-signal hover:bg-signal/20",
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
  "aria-expanded"?: boolean;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      title={props.title}
      onClick={props.onClick}
      disabled={props.disabled || props.busy}
      aria-busy={props.busy || undefined}
      aria-expanded={props["aria-expanded"]}
      className={`tg-press inline-flex min-h-8 items-center justify-center gap-2 rounded-md border px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON_CLASSES[props.variant ?? "ghost"]} ${props.className ?? ""}`}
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
      className={`rounded-sm font-mono text-[11px] tabular-nums text-ink-300 hover:text-signal focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal ${className ?? ""}`}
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
      <span className="text-[12px] text-ink-400">{props.label}</span>
      <span className={`font-mono text-lg font-semibold leading-6 tabular-nums ${valueTone[props.tone ?? "muted"]}`}>{props.value}</span>
      {props.hint ? <span className="truncate text-[10px] text-ink-400">{props.hint}</span> : null}
    </div>
  );
}

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
}

/** Quiet radio group for switching sibling views. Arrow keys and Home/End move and select; only the checked option sits in the tab order. */
export function SegmentedControl<T extends string>({
  label,
  options,
  value,
  onChange,
  disabled = false,
  className,
}: {
  label: string;
  options: readonly SegmentOption<T>[];
  value: T;
  onChange: (next: T) => void;
  disabled?: boolean;
  className?: string;
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const onKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>, idx: number) => {
    let next: number | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (idx + 1) % options.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (idx - 1 + options.length) % options.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = options.length - 1;
    if (next === null) return;
    event.preventDefault();
    onChange(options[next].value);
    refs.current[next]?.focus();
  };
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className={`inline-flex max-w-full flex-wrap self-start overflow-hidden rounded-md border border-ink-600 ${className ?? ""}`}
    >
      {options.map((option, idx) => {
        const checked = option.value === value;
        return (
          <button
            key={option.value}
            ref={(el) => {
              refs.current[idx] = el;
            }}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            onKeyDown={(e) => onKeyDown(e, idx)}
            className={`tg-press px-3 py-1.5 text-xs font-semibold tracking-wide focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50 ${
              checked ? "bg-signal/20 text-signal" : "bg-ink-800 text-ink-300 hover:text-ink-100"
            }`}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

/** Run-button errors: a rate-limit 429 gets a plain hint; every other failure keeps the API message. */
export function runErrorMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 429) {
    return "Too many runs in a short time. Wait a few seconds and try again.";
  }
  return errorMessage(err);
}

/**
 * Polls `load` every `intervalMs` and on `deps` change (`null` loads once per change). Aborts on unmount; skips ticks while the page is hidden.
 * `enabled: false` pauses loading and polling entirely; data already loaded is kept, and enabling again reloads once.
 */
export function usePoll<T>(
  load: (signal: AbortSignal) => Promise<T>,
  intervalMs: number | null,
  deps: readonly unknown[] = [],
  enabled = true,
): { data: T | null; error: unknown; loading: boolean; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;

  useEffect(() => {
    if (!enabled) return;
    const ctrl = new AbortController();
    let timer: number | undefined;
    const schedule = () => {
      if (intervalMs !== null && !ctrl.signal.aborted) timer = window.setTimeout(run, intervalMs);
    };
    const run = async () => {
      // Background tabs skip scheduled polls so an idle page never burns the per-client rate limit.
      if (timer !== undefined && document.visibilityState === "hidden") {
        schedule();
        return;
      }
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
          schedule();
        }
      }
    };
    void run();
    return () => {
      ctrl.abort();
      if (timer !== undefined) window.clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, nonce, enabled, ...deps]);

  return { data, error, loading, reload: useCallback(() => setNonce((n) => n + 1), []) };
}

/** Durations: sub-millisecond reads as "< 1 ms", under 10 ms keeps one decimal, larger values round to whole ms. */
export function formatMs(value: number): string {
  if (value < 1) return "< 1 ms";
  return value < 10 ? `${value.toFixed(1)} ms` : `${Math.round(value)} ms`;
}

export function pct(value: number, digits = 1): string {
  return `${(value * 100).toFixed(digits)}%`;
}

/** Debounces a callback so bursts (for example a 6-attack sweep) collapse into one trailing call. */
export function useDebouncedCallback(fn: () => void, waitMs: number): () => void {
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return useCallback(() => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => fnRef.current(), waitMs);
  }, [waitMs]);
}

/**
 * Controlled disclosure popover: Escape or an outside click closes it (Escape returns focus to the trigger);
 * opening moves focus to the first focusable control inside.
 */
export function Popover(props: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  trigger: ReactNode;
  triggerLabel: string;
  triggerClassName: string;
  panelLabel: string;
  widthClass?: string;
  children: ReactNode;
}) {
  const { open, onOpenChange } = props;
  const panelId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const first = panelRef.current?.querySelector<HTMLElement>(
      "input, button, select, textarea, a[href], [tabindex]:not([tabindex='-1'])",
    );
    first?.focus();
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) onOpenChange(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onOpenChange(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, onOpenChange]);

  return (
    <div ref={rootRef} className="relative">
      <button
        ref={triggerRef}
        type="button"
        aria-label={props.triggerLabel}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        onClick={() => onOpenChange(!open)}
        className={props.triggerClassName}
      >
        {props.trigger}
      </button>
      {open ? (
        <div
          id={panelId}
          ref={panelRef}
          role="dialog"
          aria-label={props.panelLabel}
          className={`tg-popover absolute right-0 top-full z-40 mt-2 max-w-[calc(100vw-2rem)] rounded-xl border border-ink-700 bg-ink-900 p-4 shadow-[0_24px_48px_-12px_rgb(0_0_0/0.8)] ${props.widthClass ?? "w-80"}`}
        >
          {props.children}
        </div>
      ) : null}
    </div>
  );
}

/** Inline prompt on an admin-only action while locked: one click opens the header Admin Auth popover. */
export function UnlockPrompt({ action }: { action: string }) {
  const { hasToken, requestUnlock } = useAuth();
  if (hasToken) return null;
  return (
    <button
      type="button"
      onClick={requestUnlock}
      className="tg-press inline-flex items-center gap-1.5 rounded-md px-1.5 py-1 text-xs text-ink-300 hover:text-signal focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
    >
      <LockIcon />
      <span>Unlock to {action}</span>
    </button>
  );
}

export function LockIcon({ open = false }: { open?: boolean }) {
  return (
    <svg
      viewBox="0 0 24 24"
      width="14"
      height="14"
      aria-hidden="true"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d={open ? "M8 11V7a4 4 0 0 1 7.8-1.3" : "M8 11V7a4 4 0 0 1 8 0v4"} />
    </svg>
  );
}
