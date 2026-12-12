import { useId, useState, type ReactNode } from "react";
import { api, ApiError, errorMessage, type DirectionLogEntry } from "../api";
import { Empty, ErrorBanner, Spinner, useDrawer, usePoll } from "./ui";

const OUTCOME_CLAMP_CHARS = 160;
const INLINE_MARKUP = /\*\*([^*\n]+)\*\*|`([^`\n]+)`/g;

/** Markdown-lite: `**bold**` and backtick code spans only, built as React nodes (never raw HTML). */
function renderInline(text: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let last = 0;
  for (const match of text.matchAll(INLINE_MARKUP)) {
    const start = match.index ?? 0;
    const [full, bold, code] = match;
    if (start > last) nodes.push(text.slice(last, start));
    if (bold !== undefined) {
      nodes.push(
        <strong key={start} className="font-semibold text-ink-100">
          {bold}
        </strong>,
      );
    } else if (code !== undefined) {
      nodes.push(
        <code key={start} className="rounded bg-ink-800 px-1 font-mono text-[11px] text-signal">
          {code}
        </code>,
      );
    }
    last = start + full.length;
  }
  if (last < text.length) nodes.push(text.slice(last));
  return nodes;
}

function describeError(err: unknown): string {
  if (err instanceof ApiError && err.status === 404) return "DIRECTION_LOG.md is not available on this server.";
  return errorMessage(err);
}

/** Right-side drawer that renders the human-gated DIRECTION_LOG as a vertical timeline. */
export default function DirectionLogDrawer({ onClose }: { onClose: () => void }) {
  const log = usePoll(api.directionLog, null);
  const { dialogRef, closeRef } = useDrawer(onClose);
  const entries = log.data?.entries ?? [];
  const title = log.data?.title ?? "Direction Log";

  return (
    <div
      className="tg-drawer-backdrop fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="direction-log-title"
        className="tg-drawer-panel tg-scroll flex h-full w-full max-w-xl flex-col overflow-y-auto border-l border-ink-700 bg-ink-900 shadow-[0_0_60px_-10px_rgb(0_0_0/0.9)]"
      >
        <header className="flex items-center gap-3 border-b border-ink-700 px-5 py-4">
          <div className="min-w-0 flex-1">
            <div className="text-[10px] uppercase tracking-[0.2em] text-ink-400">Human-gated build timeline</div>
            <h3
              id="direction-log-title"
              title={title}
              className="truncate text-sm font-semibold uppercase tracking-[0.14em] text-ink-100"
            >
              {title}
            </h3>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            className="tg-press shrink-0 rounded-md border border-ink-600 px-2.5 py-1 font-mono text-[11px] text-ink-300 hover:border-ink-400 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
          >
            Close (Esc)
          </button>
        </header>
        <div className="flex-1 space-y-5 p-5">
          {log.error !== null ? (
            <ErrorBanner
              title="Direction log unavailable"
              message={describeError(log.error)}
              onRetry={log.reload}
              busy={log.loading}
            />
          ) : null}
          {log.data === null && log.error === null ? (
            <div role="status" className="flex items-center gap-3 text-xs text-ink-400">
              <Spinner /> Loading direction log
            </div>
          ) : null}
          {log.data !== null && entries.length === 0 ? <Empty>No direction entries recorded yet.</Empty> : null}
          {entries.length > 0 ? <Timeline entries={entries} /> : null}
        </div>
      </div>
    </div>
  );
}

function Timeline({ entries }: { entries: readonly DirectionLogEntry[] }) {
  return (
    <div className="relative">
      <div aria-hidden className="absolute bottom-4 left-4 top-4 w-px bg-ink-700" />
      <ol aria-label="Direction log entries" className="relative flex flex-col gap-5">
        {entries.map((entry) => (
          <TimelineItem key={entry.index} entry={entry} />
        ))}
      </ol>
    </div>
  );
}

function TimelineItem({ entry }: { entry: DirectionLogEntry }) {
  const [expanded, setExpanded] = useState(false);
  const outcomeId = useId();
  const clamped = entry.outcome.length > OUTCOME_CLAMP_CHARS;

  return (
    <li className="flex gap-4">
      <span className="relative z-10 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-signal/50 bg-ink-900 font-mono text-[11px] font-semibold text-signal">
        {entry.index}
      </span>
      <div className="min-w-0 flex-1 space-y-2 rounded-lg border border-ink-700 bg-ink-850 p-3">
        <span className="block font-mono text-[10px] text-ink-400">{entry.timestamp}</span>
        <div className="break-words text-sm font-bold text-ink-100">{renderInline(entry.decision)}</div>
        <p className="break-words text-xs leading-5 text-ink-300">{renderInline(entry.why)}</p>
        <div className="space-y-1">
          <div className="text-[10px] uppercase tracking-[0.16em] text-ink-400">Outcome</div>
          <p
            id={outcomeId}
            className={`break-words text-xs leading-5 text-ink-200 ${clamped && !expanded ? "line-clamp-3" : ""}`}
          >
            {renderInline(entry.outcome)}
          </p>
          {clamped ? (
            <button
              type="button"
              aria-expanded={expanded}
              aria-controls={outcomeId}
              onClick={() => setExpanded((value) => !value)}
              className="rounded-sm text-[10px] uppercase tracking-wider text-signal hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-signal"
            >
              {expanded ? "Show less" : "Show more"}
            </button>
          ) : null}
        </div>
      </div>
    </li>
  );
}
