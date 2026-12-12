// Global kill switch: quarantines one MCP server for every session and agent. Admin-gated and two-step (arm, then fire).
import { useEffect, useState } from "react";
import { api, errorMessage, type KillSwitchResponse, type QueueCase } from "../api";
import { useAuth } from "../auth";
import { Button, ErrorBanner, Hash, UnlockPrompt, usePoll } from "./ui";

const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REASON_MAX = 500;
const EXTRA_SERVER_IDS: readonly string[] = ["evil-mcp"];
const TOKEN_HINT = "Unlock Admin Auth in the header to use the kill switch.";
const INPUT_CLASS =
  "rounded-md border border-ink-600 bg-ink-950 px-2.5 py-1.5 text-xs text-ink-100 placeholder:text-ink-400 focus:border-signal/60 focus-visible:outline-2 focus-visible:outline-signal";

interface KillSwitchPanelProps {
  token: string;
  ledgerTick: number;
  onLedgerChange: () => void;
  active: boolean;
}

export default function KillSwitchPanel(props: KillSwitchPanelProps) {
  const [open, setOpen] = useState(false);
  // Lifted so Close cannot unmount the form while a quarantine is in flight and drop its receipt.
  const [busy, setBusy] = useState(false);
  return (
    <section aria-labelledby="kill-switch-title" className="rounded-2xl border border-threat/30 bg-threat/[0.03]">
      <div className="flex flex-wrap items-center gap-3 px-5 py-4">
        <div className="min-w-0 flex-1">
          <h2 id="kill-switch-title" className="text-[15px] font-semibold tracking-tight text-threat">
            Emergency: Global Kill Switch
          </h2>
          <p className="mt-1 text-[13px] leading-5 text-ink-400">
            Instantly quarantine one MCP server for every session and agent. Use only when a server is compromised.
          </p>
        </div>
        <Button
          variant={open ? "ghost" : "threat"}
          disabled={busy}
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
        >
          {open ? "Close" : "Open kill switch"}
        </Button>
      </div>
      {open ? (
        <div className="border-t border-threat/20 p-5">
          <KillSwitchForm {...props} busy={busy} setBusy={setBusy} />
        </div>
      ) : null}
    </section>
  );
}

interface KillSwitchFormProps extends KillSwitchPanelProps {
  busy: boolean;
  setBusy: (value: boolean) => void;
}

function KillSwitchForm({ token, ledgerTick, onLedgerChange, active, busy, setBusy }: KillSwitchFormProps) {
  // Server options load only once the danger zone is opened.
  const queue = usePoll((s) => api.listQueue("all", s), null, [ledgerTick], active);
  const [serverId, setServerId] = useState("");
  const [reason, setReason] = useState("");
  const [armed, setArmed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { requestUnlock } = useAuth();
  useEffect(() => setArmed(false), [token, active]);
  const [receipt, setReceipt] = useState<KillSwitchResponse | null>(null);

  const hasToken = token.trim().length > 0;
  const sid = serverId.trim();
  const serverValid = SERVER_ID_RE.test(sid);
  const reasonText = reason.trim();
  const ready = hasToken && serverValid && reasonText.length > 0 && !busy;
  const options = serverOptions(queue.data?.cases ?? []);
  const disabledTitle = hasToken ? undefined : TOKEN_HINT;

  // Any change to the target or reason voids the pending confirmation and any stale error.
  const edit = () => {
    setArmed(false);
    setError(null);
  };
  const editServer = (value: string) => {
    setServerId(value);
    edit();
  };
  const editReason = (value: string) => {
    setReason(value);
    edit();
  };

  const fire = async () => {
    if (!ready || !armed) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.killSwitch({ server_id: sid, reason: reasonText }, token);
      setReceipt(res);
      setReason("");
      setArmed(false);
      onLedgerChange();
    } catch (err) {
      setError(errorMessage(err));
      setArmed(false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <p className="text-[13px] leading-5 text-ink-300">
        The server&apos;s live grants are revoked and a signed receipt is written to the audit ledger.
      </p>
      <UnlockPrompt action="use the kill switch" />

      <div className="grid gap-3 sm:grid-cols-2">
        <label className="flex flex-col gap-1 text-[11px] text-ink-300">
          Known server
          <select
            value={options.includes(sid) ? sid : ""}
            disabled={busy}
            onChange={(e) => editServer(e.target.value)}
            className={`${INPUT_CLASS} font-mono`}
          >
            <option value="">Choose a server</option>
            {options.map((id) => (
              <option key={id} value={id}>
                {id}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-[11px] text-ink-300">
          Server id
          <input
            type="text"
            value={serverId}
            disabled={busy}
            placeholder="server id"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => editServer(e.target.value)}
            className={`${INPUT_CLASS} font-mono`}
          />
        </label>
      </div>
      {queue.error ? (
        <ErrorBanner
          message={errorMessage(queue.error)}
          title="server list unavailable"
          onRetry={queue.reload}
          busy={queue.loading}
        />
      ) : null}
      {sid.length > 0 && !serverValid ? (
        <p className="text-[11px] text-threat">
          Server id must be 1 to 128 letters, digits, dots, underscores or hyphens.
        </p>
      ) : null}

      <label className="flex flex-col gap-1 text-[11px] text-ink-300">
        <span className="flex items-center gap-2">
          Reason (required)
          <span className="ml-auto font-mono text-[10px] tabular-nums text-ink-400">
            {reason.length}/{REASON_MAX}
          </span>
        </span>
        <input
          type="text"
          value={reason}
          maxLength={REASON_MAX}
          disabled={busy}
          placeholder="Why is this server being quarantined?"
          onChange={(e) => editReason(e.target.value)}
          className={INPUT_CLASS}
        />
      </label>

      <div className="flex flex-wrap items-center gap-2">
        {armed ? (
          <>
            <Button variant="threat" busy={busy} disabled={!ready} title={disabledTitle} onClick={() => void fire()}>
              Fire kill switch on {sid}
            </Button>
            <Button variant="ghost" disabled={busy} onClick={() => setArmed(false)}>
              Disarm
            </Button>
            <span className="text-[11px] text-threat">Armed. The next click quarantines {sid} everywhere.</span>
          </>
        ) : (
          <Button variant="threat" disabled={!ready} title={disabledTitle} onClick={() => { setError(null); setArmed(true); }}>
            Arm kill switch
          </Button>
        )}
      </div>

      {error ? (
        <ErrorBanner
          message={`${error} Retry requires another confirmation.`}
          title="Quarantine not confirmed"
          onRetry={() => {
            if (!hasToken) return requestUnlock();
            setError(null);
            setArmed(true);
          }}
          busy={busy}
        />
      ) : null}
      {receipt ? <QuarantineReceipt receipt={receipt} onDismiss={() => setReceipt(null)} /> : null}
    </div>
  );
}

function QuarantineReceipt({ receipt, onDismiss }: { receipt: KillSwitchResponse; onDismiss: () => void }) {
  return (
    <div role="status" className="flex flex-col gap-2 rounded-md border-2 border-threat/70 bg-threat/10 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-threat">Server quarantined</span>
        <span className="font-mono text-xs text-ink-100">{receipt.server_id}</span>
        <button
          type="button"
          onClick={onDismiss}
          className="tg-press ml-auto rounded px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-ink-400 hover:text-signal focus-visible:outline-2 focus-visible:outline-signal"
        >
          dismiss
        </button>
      </div>
      <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1.5 text-[11px]">
        <dt className="uppercase tracking-wider text-ink-400">Receipt</dt>
        <dd>
          <Hash value={receipt.receipt_id} head={12} tail={8} />
        </dd>
        <dt className="uppercase tracking-wider text-ink-400">Policy</dt>
        <dd>
          <Hash value={receipt.policy_id} head={12} tail={8} />
        </dd>
        <dt className="uppercase tracking-wider text-ink-400">Audit hash</dt>
        <dd>
          <Hash value={receipt.audit_hash} head={12} tail={8} />
        </dd>
        <dt className="uppercase tracking-wider text-ink-400">Revoked grants</dt>
        <dd className="font-mono text-ink-100">{receipt.revoked_grants}</dd>
        <dt className="uppercase tracking-wider text-ink-400">Created</dt>
        <dd className="font-mono text-ink-100">{receipt.created_at}</dd>
      </dl>
    </div>
  );
}

function serverOptions(cases: readonly QueueCase[]): string[] {
  const ids = new Set<string>(EXTRA_SERVER_IDS);
  for (const c of cases) ids.add(c.server_id);
  return [...ids].sort();
}
