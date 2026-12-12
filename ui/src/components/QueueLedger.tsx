// Four-eyes review queue plus tamper-evident audit ledger. Both halves poll the live FastAPI backend.
import { useEffect, useMemo, useState } from "react";
import {
  api,
  errorMessage,
  freshSessionId,
  type AuditEntry,
  type AuditVerifyResponse,
  type QueueCase,
  type QueueStatus,
  type Severity,
  type ThreatFinding,
} from "../api";
import {
  Badge,
  Button,
  Empty,
  ErrorBanner,
  FindingBadge,
  Hash,
  Panel,
  SEVERITY_TONE,
  Spinner,
  UnlockPrompt,
  toneClasses,
  usePoll,
  type PollState,
  type Tone,
} from "./ui";
import { useAuth } from "../auth";
import KillSwitchPanel from "./KillSwitchPanel";
import LearnedPolicies from "./LearnedPolicies";

type Filter = QueueStatus | "all";
type DecisionAction = "approve" | "reject";

/** Typed tool-name confirmation for one high-risk approval; only one case can hold it at a time. */
interface PushbackState {
  caseId: string;
  typed: string;
}

interface ActionError {
  caseId: string;
  action: DecisionAction;
  message: string;
}

const FILTERS: readonly Filter[] = ["pending", "approved", "rejected", "all"];
const STATUS_TONE: Record<QueueStatus, Tone> = { pending: "pause", approved: "safe", rejected: "threat" };
const NOTE_MAX = 500;
const QUEUE_POLL_MS = 15000;
const AUDIT_POLL_MS = 20000;
const AUDIT_PREVIEW = 12;
const RELATIVE_TICK_MS = 15000;
const TOKEN_HINT = "Unlock Admin auth in the header to decide.";
const PUSHBACK_TOP_N = 3;
const PAGE_SIZE = 6;

interface QueueLedgerProps {
  token: string;
  ledgerTick: number;
  onLedgerChange: () => void;
  /** Shared pending count polled once by the app shell. */
  pending: PollState<{ cases: QueueCase[] }>;
  /** False while the Oversight tab is hidden: no panel in this tree polls. */
  active: boolean;
}

export default function QueueLedger({ token, ledgerTick, onLedgerChange, pending, active }: QueueLedgerProps) {
  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-12">
        <div className="flex flex-col gap-5 xl:col-span-7">
          <Panel
            id="review-queue"
            title="Four-Eyes Review Queue"
            subtitle="Calls that TrustGate was unsure about are held here. Approve lets one through; reject blocks it for every agent."
          >
            <QueueSection
              token={token}
              ledgerTick={ledgerTick}
              onLedgerChange={onLedgerChange}
              pending={pending}
              active={active}
            />
          </Panel>
          <LearnedPolicies ledgerTick={ledgerTick} active={active} />
        </div>
        <Panel
          id="audit-ledger"
          title="Audit Ledger"
          subtitle="Every allow, block and human decision, chained by SHA-256 so any edit is detectable."
          className="xl:sticky xl:top-4 xl:col-span-5 xl:max-h-[calc(100vh-2rem)]"
          bodyClassName="tg-scroll xl:min-h-0 xl:overflow-y-auto"
        >
          <AuditSection ledgerTick={ledgerTick} active={active} />
        </Panel>
      </div>
      <KillSwitchPanel token={token} ledgerTick={ledgerTick} onLedgerChange={onLedgerChange} active={active} />
    </div>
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
  const s = Math.floor((now - t) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    hour12: false,
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function eventTone(eventType: string): Tone {
  const e = eventType.toLowerCase();
  if (e.includes("block") || e.includes("reject")) return "threat";
  if (e.includes("allow") || e.includes("receipt") || e.includes("approve")) return "safe";
  if (e.includes("pause") || e.includes("queue")) return "pause";
  return "muted";
}

function prettyPayload(raw: string): string {
  try {
    const parsed: unknown = JSON.parse(raw);
    return JSON.stringify(parsed, null, 2);
  } catch {
    return raw;
  }
}

/** The backend reason is usually the comma-joined rule ids, already shown as badges; hide it in that case. */
function showReason(c: QueueCase): boolean {
  const reason = c.reason.trim();
  if (reason === "" || reason === "paused for review") return false;
  const ids = new Set(c.findings.map((f) => f.rule_id));
  const parts = reason
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  return !parts.every((p) => ids.has(p) || p.startsWith("RULE_"));
}

function withoutKey<T>(record: Record<string, T>, key: string): Record<string, T> {
  const next = { ...record };
  delete next[key];
  return next;
}

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

/** Highest severity among a case's findings; a case with no findings counts as low. */
function caseRisk(findings: readonly ThreatFinding[]): Severity {
  let top: Severity = "low";
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[top]) top = f.severity;
  }
  return top;
}

/** Most severe findings first; the pushback lists only the top few. */
function topFindings(findings: readonly ThreatFinding[]): ThreatFinding[] {
  return [...findings]
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .slice(0, PUSHBACK_TOP_N);
}

function isHighRisk(risk: Severity): boolean {
  return risk === "high" || risk === "critical";
}

interface OverridePanelProps {
  c: QueueCase;
  risk: Severity;
  typed: string;
  busy: boolean;
  disabled: boolean;
  onTypedChange: (value: string) => void;
  onConfirm: () => void;
  onCancel: () => void;
}

/** One-time AI pushback for high and critical cases. Overriding requires the exact tool name typed back. */
function OverridePanel({ c, risk, typed, busy, disabled, onTypedChange, onConfirm, onCancel }: OverridePanelProps) {
  const top = topFindings(c.findings);
  const count = c.findings.length;
  const matches = typed === c.tool_name;
  const critical = risk === "critical";
  return (
    <div
      role="alert"
      className={`flex flex-col gap-3 rounded-md border p-3 ${critical ? "border-threat/60 bg-threat/10" : "border-pause/50 bg-pause/10"}`}
    >
      <div
        className={`flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider ${critical ? "text-threat" : "text-pause"}`}
      >
        TrustGate recommends rejecting this call
        <Badge tone={SEVERITY_TONE[risk]} mono>
          risk {risk}
        </Badge>
      </div>
      <p className="text-xs text-ink-200">
        {count} finding{count === 1 ? "" : "s"} flagged this call at {risk} severity. Approving lets it reach the tool.
        Rejecting keeps it blocked and compiles a learned block policy for every session and agent.
      </p>
      <ul className="flex flex-col gap-1.5">
        {top.map((f, i) => (
          <li key={`${f.rule_id}-${i}`} className="flex flex-wrap items-start gap-2 text-xs">
            <FindingBadge finding={f} />
            <span className="min-w-0 flex-1 text-ink-300">{f.message}</span>
          </li>
        ))}
      </ul>
      <label className="flex flex-col gap-1.5 text-xs text-ink-300">
        <span>
          Type <span className="font-mono text-ink-100">{c.tool_name}</span> to confirm the override
        </span>
        <input
          type="text"
          value={typed}
          autoFocus
          disabled={busy}
          autoComplete="off"
          spellCheck={false}
          aria-label="Tool name confirmation"
          onChange={(e) => onTypedChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Escape") onCancel();
          }}
          className="rounded-md border border-ink-edge bg-ink-950 px-3 py-2 font-mono text-sm text-ink-100 focus:border-signal"
        />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="threat"
          busy={busy}
          disabled={disabled || !matches}
          title={matches ? undefined : "Type the tool name exactly to enable the override"}
          onClick={onConfirm}
        >
          Confirm Override
        </Button>
        <Button variant="ghost" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

function QueueSection({ token, ledgerTick, onLedgerChange, pending, active }: QueueLedgerProps) {
  const pendingCount = pending.error ? null : pending.data?.cases.length ?? null;
  const [filter, setFilter] = useState<Filter>("pending");
  const { requestUnlock } = useAuth();
  const [page, setPage] = useState(0);
  // The load carries its own filter, so rows from a previous tab are never shown under the current one.
  const filtered = usePoll(
    async (s) => ({ filter, cases: (await api.listQueue(filter, s)).cases }),
    QUEUE_POLL_MS,
    [ledgerTick, filter],
    active && filter !== "pending",
  );
  const queue = filter === "pending" ? pending : filtered;
  const now = useNow(RELATIVE_TICK_MS);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [goldenToggles, setGoldenToggles] = useState<Record<string, boolean>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [pushback, setPushback] = useState<PushbackState | null>(null);
  const [actionError, setActionError] = useState<ActionError | null>(null);
  const [notice, setNotice] = useState<{ tone: Tone; text: string } | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [seedError, setSeedError] = useState<string | null>(null);

  // An empty queue hides the human-review story, so offer one public test attack that lands a real case here.
  const sendTestAttack = async () => {
    if (seeding) return;
    setSeeding(true);
    setSeedError(null);
    try {
      await api.runScenario("canary_exfil", freshSessionId("queue"));
      onLedgerChange();
      pending.reload();
    } catch (err) {
      setSeedError(errorMessage(err));
    } finally {
      setSeeding(false);
    }
  };

  const hasToken = token.trim().length > 0;
  useEffect(() => setPushback(null), [active, token]);
  const cases = filter === "pending" ? pending.data?.cases ?? null
    : filtered.data?.filter === filter ? filtered.data.cases : null;
  const pageCount = Math.max(1, Math.ceil((cases?.length ?? 0) / PAGE_SIZE));
  const current = Math.min(page, pageCount - 1);
  const pageCases = cases?.slice(current * PAGE_SIZE, (current + 1) * PAGE_SIZE) ?? [];

  // A high-risk approval needs the tool name typed back, and that confirmation covers only the case it was typed for.
  const approvalCleared = (c: QueueCase): boolean =>
    !isHighRisk(caseRisk(c.findings)) || (pushback?.caseId === c.case_id && pushback.typed === c.tool_name);

  const changeFilter = (next: Filter) => {
    setFilter(next);
    setPage(0);
    setPushback(null);
  };
  const goToPage = (next: number) => {
    setPage(next);
    setPushback(null);
    document.getElementById("review-queue")?.scrollIntoView({ block: "start" });
  };
  const openPushback = (caseId: string) => setPushback({ caseId, typed: "" });
  const typePushback = (caseId: string, typed: string) =>
    setPushback((prev) => (prev?.caseId === caseId ? { caseId, typed } : prev));
  const closePushback = () => setPushback(null);

  const decide = async (c: QueueCase, action: DecisionAction) => {
    if (!hasToken || busyId !== null || queue.error || c.status !== "pending" || (action === "approve" && !approvalCleared(c))) return;
    setBusyId(c.case_id);
    setNotice(null);
    try {
      await api.decide(
        c.case_id,
        {
          action,
          append_to_golden: goldenToggles[c.case_id] ?? false,
          note: notes[c.case_id]?.trim() || undefined,
        },
        token,
      );
      setActionError(null);
      setPushback((prev) => (prev?.caseId === c.case_id ? null : prev));
      setNotes((prev) => withoutKey(prev, c.case_id));
      setGoldenToggles((prev) => withoutKey(prev, c.case_id));
      setNotice(
        action === "reject"
          ? {
              tone: "safe",
              text: `Rejected ${c.server_id}/${c.tool_name}. A learned block policy was compiled and now applies across all sessions and agents.`,
            }
          : {
              tone: "pause",
              text: `Approved ${c.server_id}/${c.tool_name} as a human override. The call proceeds and the decision is in the audit ledger.`,
            },
      );
      onLedgerChange();
    } catch (err) {
      setPushback(null);
      setActionError({ caseId: c.case_id, action, message: errorMessage(err) });
    } finally {
      setBusyId(null);
      queue.reload();
    }
  };

  // A retry never bypasses fresh confirmation, even if the prior submission timed out.
  const retryFor = (c: QueueCase) => {
    if (!actionError || actionError.caseId !== c.case_id) return;
    if (!hasToken) return requestUnlock;
    if (queue.error) return queue.reload;
    if (actionError.action === "approve" && isHighRisk(caseRisk(c.findings))) {
      return () => {
        setActionError(null);
        openPushback(c.case_id);
      };
    }
    return () => void decide(c, actionError.action);
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[13px] text-ink-300">
          {pendingCount === null ? "Count unavailable" : pendingCount === 0 ? "Nothing waiting" : `${pendingCount} waiting for review`}
        </span>
        <UnlockPrompt action="approve or reject" />
        <div role="group" aria-label="Queue filter" className="ml-auto flex flex-wrap gap-1 rounded-lg bg-ink-950/60 p-0.5">
          {FILTERS.map((f) => (
            <button
              key={f}
              type="button"
              aria-pressed={filter === f}
              onClick={() => changeFilter(f)}
              className={`tg-press rounded-md px-2.5 py-1 text-xs capitalize focus-visible:outline-2 focus-visible:outline-signal ${
                filter === f ? "bg-ink-700 text-ink-100" : "text-ink-400 hover:text-ink-100"
              }`}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      {notice ? (
        <div role="status" className={`rounded-md border px-3 py-2 text-xs ${toneClasses(notice.tone)}`}>
          {notice.text}
        </div>
      ) : null}

      {filter !== "pending" && queue.error ? (
        <ErrorBanner
          message={errorMessage(queue.error)}
          title="queue unavailable"
          onRetry={queue.reload}
          busy={queue.loading}
        />
      ) : null}
      {cases === null && queue.error === null ? (
        <div className="flex items-center gap-2 text-xs text-ink-400">
          <Spinner /> loading queue
        </div>
      ) : null}

      {cases !== null && cases.length === 0 && filter === "pending" ? (
        <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-ink-700 px-6 py-6 text-center">
          <span className="text-sm text-ink-200">Queue clear. Nothing awaits human review.</span>
          <span className="max-w-md text-xs leading-5 text-ink-400">
            Send one Secret leak call through TrustGate. It is blocked and lands here, so you can see what a
            reviewer decides on.
          </span>
          <Button variant="pause" busy={seeding} onClick={() => void sendTestAttack()}>
            Send a test attack
          </Button>
          {seedError ? (
            <ErrorBanner title="Test attack failed" message={seedError} onRetry={() => void sendTestAttack()} busy={seeding} />
          ) : null}
        </div>
      ) : null}
      {cases !== null && cases.length === 0 && filter !== "pending" ? (
        <Empty>{filter === "all" ? "No cases yet. Held calls appear here." : `No ${filter} cases yet.`}</Empty>
      ) : null}

      {cases !== null && cases.length > 0 ? (
        <>
          <ul className="flex flex-col gap-3">
            {pageCases.map((c) => (
              <CaseCard
                key={c.case_id}
                c={c}
                now={now}
                hasToken={hasToken}
                busy={busyId === c.case_id}
                locked={busyId !== null || queue.error !== null}
                note={notes[c.case_id] ?? ""}
                appendGolden={goldenToggles[c.case_id] ?? false}
                pushbackTyped={pushback?.caseId === c.case_id ? pushback.typed : null}
                error={actionError?.caseId === c.case_id ? `${actionError.action === "approve" ? "Approval" : "Rejection"} not confirmed. ${actionError.message}` : null}
                onRetry={retryFor(c)}
                onNoteChange={(v) => setNotes((prev) => ({ ...prev, [c.case_id]: v }))}
                onGoldenChange={(v) => setGoldenToggles((prev) => ({ ...prev, [c.case_id]: v }))}
                onPushbackOpen={() => openPushback(c.case_id)}
                onPushbackTyped={(v) => typePushback(c.case_id, v)}
                onPushbackCancel={closePushback}
                onDecide={(action) => void decide(c, action)}
              />
            ))}
          </ul>
          {cases.length > PAGE_SIZE ? (
            <nav
              aria-label="Queue pages"
              className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-700/60 pt-3"
            >
              <span className="text-xs tabular-nums text-ink-400">
                Showing {current * PAGE_SIZE + 1} to {current * PAGE_SIZE + pageCases.length} of {cases.length}
              </span>
              <div className="flex items-center gap-2">
                <Button variant="ghost" disabled={current === 0} onClick={() => goToPage(current - 1)}>
                  Previous
                </Button>
                <span className="w-14 text-center font-mono text-xs tabular-nums text-ink-300">
                  {current + 1} / {pageCount}
                </span>
                <Button variant="ghost" disabled={current >= pageCount - 1} onClick={() => goToPage(current + 1)}>
                  Next
                </Button>
              </div>
            </nav>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

interface CaseCardProps {
  c: QueueCase;
  now: number;
  hasToken: boolean;
  busy: boolean;
  locked: boolean;
  note: string;
  appendGolden: boolean;
  /** Typed tool-name confirmation while the high-risk approval is open; null when closed. */
  pushbackTyped: string | null;
  error: string | null;
  /** Set only when repeating the failed decision is allowed. */
  onRetry: (() => void) | undefined;
  onNoteChange: (value: string) => void;
  onGoldenChange: (value: boolean) => void;
  onPushbackOpen: () => void;
  onPushbackTyped: (value: string) => void;
  onPushbackCancel: () => void;
  onDecide: (action: DecisionAction) => void;
}

function CaseCard({
  c,
  now,
  hasToken,
  busy,
  locked,
  note,
  appendGolden,
  pushbackTyped,
  error,
  onRetry,
  onNoteChange,
  onGoldenChange,
  onPushbackOpen,
  onPushbackTyped,
  onPushbackCancel,
  onDecide,
}: CaseCardProps) {
  const pending = c.status === "pending";
  const risk = caseRisk(c.findings);
  const highRisk = isHighRisk(risk);
  const decideDisabled = !hasToken || locked;
  const decideTitle = hasToken ? undefined : TOKEN_HINT;
  const approve = () => {
    if (highRisk) onPushbackOpen();
    else onDecide("approve");
  };

  return (
    <li className="rounded-xl border border-ink-700/70 bg-ink-850/50 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-[13px] text-ink-100">
          {c.server_id}
          <span className="px-1 text-ink-500">/</span>
          {c.tool_name}
        </span>
        <Badge tone={STATUS_TONE[c.status]}>{c.status}</Badge>
        <Badge tone={SEVERITY_TONE[risk]} title="case risk: highest severity among its findings">
          {risk} risk
        </Badge>
        <time dateTime={c.created_at} title={c.created_at} className="ml-auto text-xs text-ink-400">
          {relativeTime(c.created_at, now)}
        </time>
      </div>
      {showReason(c) ? <p className="mt-2 text-[13px] text-ink-300">{c.reason}</p> : null}
      {c.findings.length > 0 ? (
        <p className="mt-2 text-[13px] leading-5 text-ink-300">{topFindings(c.findings)[0]?.message}</p>
      ) : null}

      {c.findings.length > 0 ? (
        <div className="mt-2.5 flex flex-wrap gap-1.5" aria-label="Rules that fired">
          {c.findings.map((f, i) => (
            <FindingBadge key={`${f.rule_id}-${i}`} finding={f} />
          ))}
        </div>
      ) : null}

      {c.decided_at || c.reviewer_note ? (
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-400">
          <span className="flex items-center gap-1">
            case <Hash value={c.case_id} head={8} tail={4} />
          </span>
          {c.decided_at ? (
            <time dateTime={c.decided_at} title={c.decided_at}>
              decided {relativeTime(c.decided_at, now)}
            </time>
          ) : null}
          {c.reviewer_note ? <span className="text-ink-300">note: {c.reviewer_note}</span> : null}
        </div>
      ) : null}

      {pending ? (
        <div className="mt-4 flex flex-col gap-3 border-t border-ink-700/70 pt-4">
          <div className="flex flex-wrap items-center gap-3">
            <input
              type="text"
              value={note}
              maxLength={NOTE_MAX}
              placeholder="Reviewer note (optional)"
              aria-label="Reviewer note"
              onChange={(e) => onNoteChange(e.target.value)}
              className="min-w-0 flex-1 rounded-md border border-ink-edge bg-ink-950 px-2.5 py-1.5 text-xs text-ink-100 placeholder:text-ink-400 focus:border-signal/60 focus-visible:outline-2 focus-visible:outline-signal"
            />
            <label className="inline-flex shrink-0 cursor-pointer select-none items-center gap-2 text-xs text-ink-300">
              <input
                type="checkbox"
                role="switch"
                className="peer sr-only"
                checked={appendGolden}
                onChange={(e) => onGoldenChange(e.target.checked)}
              />
              <span className="relative inline-flex h-4 w-7 shrink-0 rounded-full border border-ink-edge bg-ink-800 transition-colors after:absolute after:left-0.5 after:top-1/2 after:size-3 after:-translate-y-1/2 after:rounded-full after:bg-ink-400 after:transition-transform after:content-[''] peer-checked:border-signal/60 peer-checked:bg-signal/25 peer-checked:after:translate-x-3 peer-checked:after:bg-signal peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-signal" />
              Append to Golden Set
            </label>
          </div>
          {pushbackTyped !== null ? (
            <OverridePanel
              c={c}
              risk={risk}
              typed={pushbackTyped}
              busy={busy}
              disabled={decideDisabled}
              onTypedChange={onPushbackTyped}
              onConfirm={() => onDecide("approve")}
              onCancel={onPushbackCancel}
            />
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            {pushbackTyped !== null ? null : (
              <Button variant={highRisk ? "pause" : "safe"} busy={busy} disabled={decideDisabled} title={decideTitle} onClick={approve}>
                {highRisk ? "Approve override" : "Approve"}
              </Button>
            )}
            <Button
              variant="threat"
              busy={busy}
              disabled={decideDisabled}
              title={decideTitle}
              onClick={() => onDecide("reject")}
            >
              Reject
            </Button>
            <span className="ml-auto font-mono text-xs tabular-nums text-ink-400">
              {note.length}/{NOTE_MAX}
            </span>
          </div>
          {error ? (
            <ErrorBanner message={error} onRetry={onRetry} busy={busy} />
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

function AuditSection({ ledgerTick, active }: { ledgerTick: number; active: boolean }) {
  const audit = usePoll((s) => api.audit(100, s), AUDIT_POLL_MS, [ledgerTick], active);
  const [showAll, setShowAll] = useState(false);
  const chain = useMemo(() => buildChain(audit.data?.entries ?? []), [audit.data]);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<(AuditVerifyResponse & { checkedAt: string }) | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [openPayloads, setOpenPayloads] = useState<ReadonlySet<number>>(() => new Set());

  const verify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const result = await api.verifyAudit();
      setVerifyResult({ ...result, checkedAt: new Date().toISOString() });
    } catch (err) {
      setVerifyResult(null);
      setVerifyError(errorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  const togglePayload = (seq: number) => {
    setOpenPayloads((prev) => {
      const next = new Set(prev);
      if (next.has(seq)) next.delete(seq);
      else next.add(seq);
      return next;
    });
  };

  const entries = chain.newestFirst;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[13px] text-ink-300">
          {audit.data ? `${entries.length} most recent entries` : audit.error ? "No data" : "Loading"}
        </span>
        <Button
          variant="secondary"
          className="ml-auto"
          busy={verifying}
          onClick={() => void verify()}
        >
          Verify chain integrity
        </Button>
      </div>

      {verifyResult ? <VerifyResult result={verifyResult} /> : null}
      {verifyError ? (
        <ErrorBanner
          message={verifyError}
          title="verification failed"
          onRetry={() => void verify()}
          busy={verifying}
        />
      ) : null}
      {audit.error ? (
        <ErrorBanner
          message={errorMessage(audit.error)}
          title="ledger unavailable"
          onRetry={audit.reload}
          busy={audit.loading}
        />
      ) : null}
      {audit.data === null && audit.error === null ? (
        <div className="flex items-center gap-2 text-xs text-ink-400">
          <Spinner /> loading ledger
        </div>
      ) : null}

      {audit.data && entries.length === 0 ? <Empty>No audit entries yet. Every verdict appends here.</Empty> : null}

      {entries.length > 0 ? (
        <ul className="flex flex-col gap-2">
          {(showAll ? entries : entries.slice(0, AUDIT_PREVIEW)).map((e) => (
            <AuditRow
              key={e.seq}
              entry={e}
              broken={chain.broken.has(e.seq)}
              open={openPayloads.has(e.seq)}
              onToggle={() => togglePayload(e.seq)}
            />
          ))}
        </ul>
      ) : null}
      {entries.length > AUDIT_PREVIEW ? (
        <Button variant="ghost" className="self-start" onClick={() => setShowAll((v) => !v)}>
          {showAll ? "Show fewer" : `Show all ${entries.length}`}
        </Button>
      ) : null}
    </div>
  );
}

/** Orders entries newest first and flags each seq whose prev_hash misses the previous seq's entry_hash in the list. */
function buildChain(entries: readonly AuditEntry[]): { newestFirst: AuditEntry[]; broken: ReadonlySet<number> } {
  const ascending = [...entries].sort((a, b) => a.seq - b.seq);
  const broken = new Set<number>();
  for (let i = 1; i < ascending.length; i++) {
    const cur = ascending[i];
    const prev = ascending[i - 1];
    if (cur && prev && cur.prev_hash !== prev.entry_hash) broken.add(cur.seq);
  }
  return { newestFirst: ascending.reverse(), broken };
}

function VerifyResult({ result }: { result: AuditVerifyResponse & { checkedAt: string } }) {
  const label = result.valid
    ? `CHAIN INTACT: ${result.total_entries} entries verified`
    : result.broken_seq !== null
      ? `CHAIN BROKEN at seq ${result.broken_seq}`
      : "CHAIN BROKEN";
  return (
    <div
      role="status"
      className={`flex flex-wrap items-center gap-3 rounded-md border px-3 py-2 font-mono text-xs font-semibold tracking-wide ${toneClasses(result.valid ? "safe" : "threat")}`}
    >
      <span>{label}</span>
      <span className="ml-auto text-xs font-normal text-ink-400">
        checked {formatTimestamp(result.checkedAt)}
      </span>
    </div>
  );
}

interface AuditRowProps {
  entry: AuditEntry;
  broken: boolean;
  open: boolean;
  onToggle: () => void;
}

function AuditRow({ entry: e, broken, open, onToggle }: AuditRowProps) {
  return (
    <li
      className={`rounded-lg border px-3 py-2.5 ${broken ? "border-threat/60 bg-threat/5" : "border-ink-700/60 bg-ink-850/40"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-ink-100">#{e.seq}</span>
        <time dateTime={e.timestamp} title={e.timestamp} className="font-mono text-xs text-ink-400">
          {formatTimestamp(e.timestamp)}
        </time>
        <Badge tone={eventTone(e.event_type)} mono>
          {e.event_type}
        </Badge>
        {broken ? (
          <Badge tone="threat" mono title="prev_hash does not match the entry_hash of the previous seq in this list">
            broken link
          </Badge>
        ) : null}
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          className="tg-press ml-auto rounded px-1.5 py-1.5 font-mono text-xs uppercase tracking-wider text-ink-400 hover:text-signal focus-visible:outline-2 focus-visible:outline-signal"
        >
          {open ? "hide payload" : "payload"}
        </button>
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-2">
        <ChainField label="prev" value={e.prev_hash} />
        <LinkGlyph broken={broken} />
        <ChainField label="entry" value={e.entry_hash} />
      </div>

      {open ? (
        <pre className="tg-scroll mt-2 max-h-48 overflow-auto rounded border border-ink-700 bg-ink-950 p-2 font-mono text-xs leading-4 text-ink-300">
          {prettyPayload(e.payload_json)}
        </pre>
      ) : null}
    </li>
  );
}

function ChainField({ label, value }: { label: string; value: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className="text-xs uppercase tracking-wider text-ink-400">{label}</span>
      <Hash value={value} head={8} tail={6} />
    </span>
  );
}

function LinkGlyph({ broken }: { broken: boolean }) {
  return (
    <svg
      viewBox="0 0 24 24"
      role="img"
      aria-label={broken ? "chain link broken" : "chain link intact"}
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`h-3.5 w-3.5 shrink-0 ${broken ? "text-threat" : "text-ink-400"}`}
    >
      <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
      <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
    </svg>
  );
}
