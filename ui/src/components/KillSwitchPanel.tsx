// Global kill switch: quarantines one MCP server for every session and agent. Admin-gated and two-step (arm, then fire).
import { useState } from "react";
import { api, errorMessage, type KillSwitchResponse, type QueueCase } from "../api";
import { Badge, Button, ErrorBanner, Hash, StatusDot, usePoll } from "./ui";

const SERVER_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REASON_MAX = 500;
const EXTRA_SERVER_IDS: readonly string[] = ["evil-mcp"];
const TOKEN_HINT = "Admin token required to arm or fire the kill switch. Set it in the telemetry strip.";
const INPUT_CLASS =
  "rounded-md border border-ink-600 bg-ink-950 px-2.5 py-1.5 text-xs text-ink-100 placeholder:text-ink-500 focus:border-signal/60 focus:outline-none";

interface KillSwitchPanelProps {
  token: string;
  ledgerTick: number;
  onLedgerChange: () => void;
}

export default function KillSwitchPanel({ token, ledgerTick, onLedgerChange }: KillSwitchPanelProps) {
  const queue = usePoll((s) => api.listQueue("all", s), null, [ledgerTick]);
  const [serverId, setServerId] = useState("");
  const [reason, setReason] = useState("");
  const [armed, setArmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<KillSwitchResponse | null>(null);

  const hasToken = token.trim().length > 0;
  const sid = serverId.trim();
  const serverValid = SERVER_ID_RE.test(sid);
  const reasonText = reason.trim();
  const ready = hasToken && serverValid && reasonText.length > 0 && !busy;
  const options = serverOptions(queue.data?.cases ?? []);
  const disabledTitle = hasToken ? undefined : TOKEN_HINT;

  const editServer = (value: string) => {
    setServerId(value);
    setArmed(false);
  };
  const editReason = (value: string) => {
    setReason(value);
    setArmed(false);
  };

  const fire = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.killSwitch({ server_id: sid, reason: reasonText }, token);
      setReceipt(res);
      setReason("");
      onLedgerChange();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setArmed(false);
      setBusy(false);
    }
  };

  return (
    <section
      aria-labelledby="kill-switch-title"
      className="flex flex-col gap-3 rounded-md border-2 border-threat/50 bg-threat/5 p-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <StatusDot tone="threat" />
        <h3 id="kill-switch-title" className="text-sm font-semibold uppercase tracking-[0.14em] text-threat">
          Global Kill Switch
        </h3>
        <Badge tone="threat" mono>
          critical
        </Badge>
      </div>
      <p className="text-[11px] text-ink-300">
        Quarantines one MCP server for every session and agent: its live grants are revoked and a signed receipt is
        written to the audit ledger.
      </p>
      {!hasToken ? <p className="text-[11px] text-pause">{TOKEN_HINT}</p> : null}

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
      {sid.length > 0 && !serverValid ? (
        <p className="text-[11px] text-threat">
          Server id must be 1 to 128 letters, digits, dots, underscores or hyphens.
        </p>
      ) : null}

      <label className="flex flex-col gap-1 text-[11px] text-ink-300">
        <span className="flex items-center gap-2">
          Reason (required)
          <span className="ml-auto font-mono text-[10px] text-ink-500">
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
          <Button variant="threat" disabled={!ready} title={disabledTitle} onClick={() => setArmed(true)}>
            Arm kill switch
          </Button>
        )}
      </div>

      {error ? <ErrorBanner message={error} title="kill switch failed" /> : null}
      {receipt ? <QuarantineReceipt receipt={receipt} onDismiss={() => setReceipt(null)} /> : null}
    </section>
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
          className="ml-auto font-mono text-[10px] uppercase tracking-wider text-ink-400 hover:text-signal"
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
