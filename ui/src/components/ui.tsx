// Shared Mission Control primitives. Panels compose these; do not fork the palette.
import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { useAuth } from "../auth";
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
      className={`tg-panel flex min-w-0 flex-col rounded-2xl border border-ink-700 bg-ink-900 ${props.className ?? ""}`}
    >
      <header className="flex flex-col items-start gap-3 px-5 pt-5 sm:flex-row sm:gap-4">
        <div className="min-w-0 flex-1">
          <h2 id={headingId} className="text-lg font-semibold leading-6 tracking-tight text-ink-100">
            {props.title}
          </h2>
          {props.subtitle ? <p className="mt-1 text-[13px] leading-5 text-ink-400">{props.subtitle}</p> : null}
        </div>
        {props.actions ? <div className="flex max-w-full flex-wrap items-center gap-2 sm:max-w-[55%]">{props.actions}</div> : null}
      </header>
      <div className={`flex-1 p-5 ${props.bodyClassName ?? ""}`}>{props.children}</div>
    </section>
  );
}

/** Small uppercase section label used inside panels. */
export function SectionLabel({ children, id }: { children: ReactNode; id?: string }) {
  return (
    <h3 id={id} className="text-xs font-semibold uppercase tracking-[0.14em] text-ink-300">
      {children}
    </h3>
  );
}

export function Badge(props: { tone?: Tone; mono?: boolean; title?: string; children: ReactNode }) {
  return (
    <span
      title={props.title}
      className={`inline-flex max-w-full items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold leading-4 [overflow-wrap:anywhere] ${props.mono ? "font-mono" : ""} ${toneClasses(props.tone ?? "muted")}`}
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
  ghost: "border-ink-edge bg-ink-800 text-ink-100 hover:border-ink-400",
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
      className={`tg-press inline-flex min-h-9 items-center justify-center gap-2 rounded-lg border px-3.5 py-1.5 text-[13px] font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON_CLASSES[props.variant ?? "ghost"]} ${props.className ?? ""}`}
    >
      {props.busy ? <Spinner /> : null}
      {props.children}
    </button>
  );
}

/**
 * SVG defs that give a chart depth without moving any value: a soft drop shadow for lines and a
 * vertical fade per color for fills. Reference them as `url(#${id}-shadow)` and `url(#${id}-fill-${key})`.
 * The shadow filter uses user-space units so perfectly flat lines (zero-height boxes) still render.
 */
export function ChartDepthDefs({ id, colors }: { id: string; colors: Record<string, string> }) {
  return (
    <defs>
      <filter id={`${id}-shadow`} filterUnits="userSpaceOnUse" x="-10%" y="-10%" width="120%" height="130%">
        <feDropShadow dx="0" dy="3" stdDeviation="2.5" floodColor="#000" floodOpacity="0.65" />
      </filter>
      {Object.entries(colors).map(([key, color]) => (
        <linearGradient key={key} id={`${id}-fill-${key}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" style={{ stopColor: color, stopOpacity: 0.3 }} />
          <stop offset="100%" style={{ stopColor: color, stopOpacity: 0 }} />
        </linearGradient>
      ))}
    </defs>
  );
}

/** Banner over a recorded run so it is never mistaken for a live result. */
export function ExampleNotice({ action, recordedAt }: { action: string; recordedAt: string }) {
  return (
    <p className="flex flex-wrap items-baseline gap-x-2 gap-y-1 rounded-lg border border-signal/35 bg-signal/[.07] px-3 py-2 text-[13px] leading-5 text-ink-200">
      <span className="font-semibold text-signal">Example run, press {action} to do it live.</span>
      <span className="text-xs text-ink-400">Recorded from the live API on {recordedAt}.</span>
    </p>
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
  const [feedback, setFeedback] = useState("");
  const short = value.length > head + tail + 1 ? `${value.slice(0, head)}…${value.slice(-tail)}` : value;
  useEffect(() => {
    if (!feedback) return;
    const timer = window.setTimeout(() => setFeedback(""), 1800);
    return () => window.clearTimeout(timer);
  }, [feedback]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback("Copied");
    } catch {
      setFeedback("Copy failed");
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      title={value}
      aria-live="polite"
      className={`-mx-1 -my-1.5 rounded-sm px-1 py-1.5 font-mono text-xs tabular-nums text-ink-300 hover:text-signal focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal ${className ?? ""}`}
    >
      {feedback || short}
    </button>
  );
}

export function ErrorBanner({ message, title, onRetry, busy }: {
  message: string;
  title?: string;
  onRetry?: () => void;
  busy?: boolean;
}) {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-xl border border-pause/35 bg-pause/[.06] px-4 py-3 text-[13px] leading-5">
      <div className="min-w-36 flex-1 text-ink-200">
        {title ? <div className="font-semibold text-pause first-letter:uppercase">{title}</div> : null}
        {message}
      </div>
      {onRetry && <Button busy={busy} onClick={onRetry}>Retry</Button>}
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
      {props.hint ? <span className="truncate text-xs text-ink-400">{props.hint}</span> : null}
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
      className={`inline-flex max-w-full flex-wrap gap-1 self-start rounded-xl border border-ink-edge bg-ink-950/70 p-1 ${className ?? ""}`}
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
            className={`tg-press rounded-lg border px-3 py-1.5 text-[13px] font-semibold focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-signal disabled:cursor-not-allowed disabled:opacity-50 ${
              checked ? "border-signal/70 bg-signal/20 text-signal" : "border-transparent text-ink-300 hover:bg-ink-800 hover:text-ink-100"
            }`}
          >
            {option.label}
          </button>
        );
      })}
    </div>
  );
}

export interface PollState<T> {
  data: T | null;
  error: unknown;
  loading: boolean;
  reload: () => void;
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
): PollState<T> {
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
    <div ref={rootRef} onBlur={(event) => {
      if (open && event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) onOpenChange(false);
    }}>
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
          className={`tg-popover tg-scroll absolute right-0 top-full z-40 mt-2 max-h-[calc(100dvh-12rem)] max-w-[calc(100vw-2.5rem)] overflow-y-auto rounded-xl border border-ink-600 bg-ink-900 p-4 shadow-2xl md:max-h-[calc(100dvh-6rem)] ${props.widthClass ?? "w-80"}`}
        >
          {props.children}
        </div>
      ) : null}
    </div>
  );
}

/** Keep focus and scroll inside the drawer, then restore the original trigger. */
export function useDrawer(onClose: () => void) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const previous = document.activeElement;
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
      const dialog = dialogRef.current;
      if (!dialog || event.key !== "Tab") return;
      const controls = dialog.querySelectorAll<HTMLElement>(
        'button:enabled, a[href], input:enabled, select:enabled, textarea:enabled, summary, [tabindex="0"]',
      );
      const first = controls[0];
      const last = controls[controls.length - 1];
      const active = document.activeElement;
      if (!dialog.contains(active) || active === (event.shiftKey ? first : last)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      document.body.style.overflow = overflow;
      if (previous instanceof HTMLElement) previous.focus();
    };
  }, [onClose]);
  return { dialogRef, closeRef };
}

/** Inline prompt on an admin-only action while locked: one click opens the header Admin Auth popover. */
export function UnlockPrompt({ action }: { action: string }) {
  const { hasToken, requestUnlock } = useAuth();
  if (hasToken) return null;
  return (
    <button
      type="button"
      onClick={requestUnlock}
      className="tg-press inline-flex items-center gap-1.5 rounded-md px-1.5 py-1.5 text-xs text-ink-300 hover:text-signal focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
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
