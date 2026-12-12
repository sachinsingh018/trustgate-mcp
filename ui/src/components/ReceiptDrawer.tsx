import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, errorMessage, type ExecuteResponse, type ReceiptRecord, type ReceiptVerifyResponse } from "../api";
import {
  canonicalReceiptV1,
  pythonVerifyCommand,
  tamperCanonicalJson,
  verifyReceiptInBrowser,
  type BrowserVerifyResult,
} from "../lib/receiptCrypto";
import LatencyWaterfall from "./LatencyWaterfall";
import VaultTracePanel from "./VaultTracePanel";
import { Button, ErrorBanner, Spinner, toneClasses, useDrawer, type Tone } from "./ui";

type ReceiptState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; receipt: ReceiptRecord; verification: ReceiptVerifyResponse };

interface ReceiptDrawerProps {
  receiptId: string;
  onClose: () => void;
  /** Execution response that produced the receipt; adds the latency waterfall and vault trace. */
  execution?: ExecuteResponse;
  /**
   * Recorded example receipt and the server's answer at recording time. Shown instead of fetching,
   * because this server may not hold that receipt; the browser signature check still runs live.
   */
  recorded?: { receipt: ReceiptRecord; verification: ReceiptVerifyResponse };
}

const COPY_FEEDBACK_MS = 2000;

/** Modal drawer that fetches a signed receipt, asks the server to verify it, and re-verifies it in the browser. Render outside Panel (backdrop-blur traps fixed children). */
export default function ReceiptDrawer({ receiptId, onClose, execution, recorded }: ReceiptDrawerProps) {
  const [state, setState] = useState<ReceiptState>(
    recorded ? { status: "ready", ...recorded } : { status: "loading" },
  );
  const [attempt, setAttempt] = useState(0);
  const { dialogRef, closeRef } = useDrawer(onClose);

  // Re-runs on receipt change and on retry; the cancelled flag drops responses for a receipt no longer shown.
  useEffect(() => {
    if (recorded) return;
    let cancelled = false;
    setState((prev) => (prev.status === "loading" ? prev : { status: "loading" }));
    Promise.all([api.getReceipt(receiptId), api.verifyReceipt(receiptId)])
      .then(([receipt, verification]) => {
        if (!cancelled) setState({ status: "ready", receipt, verification });
      })
      .catch((err: unknown) => {
        if (!cancelled) setState({ status: "error", message: errorMessage(err) });
      });
    return () => {
      cancelled = true;
    };
  }, [receiptId, attempt, recorded]);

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
        aria-labelledby="receipt-drawer-title"
        className="tg-drawer-panel tg-scroll flex h-full w-full max-w-xl flex-col overflow-y-auto border-l border-ink-700 bg-ink-900 shadow-[0_0_60px_-10px_rgb(0_0_0/0.9)]"
      >
        <header className="flex items-center gap-3 border-b border-ink-700 px-5 py-4">
          <div className="min-w-0">
            <div className="text-xs uppercase tracking-[0.2em] text-ink-400">Signed verdict receipt</div>
            <h3 id="receipt-drawer-title" className="truncate text-sm font-semibold uppercase tracking-[0.14em] text-ink-100">
              Ed25519 Receipt
            </h3>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            className="tg-press ml-auto shrink-0 rounded-md border border-ink-edge px-2.5 py-1 font-mono text-xs text-ink-300 hover:border-ink-400 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
          >
            Close (Esc)
          </button>
        </header>
        <div className="flex-1 space-y-5 p-5">
          {recorded ? (
            <p className="rounded-lg border border-signal/35 bg-signal/[.07] px-3 py-2 text-[13px] leading-5 text-ink-200">
              Recorded example. The two server checks below were captured when this run was recorded; the
              browser check runs now on these exact bytes.
            </p>
          ) : null}
          <ReceiptBody
            state={state}
            execution={execution}
            onRetry={() => setAttempt((n) => n + 1)}
          />
        </div>
      </div>
    </div>
  );
}

function ReceiptBody({
  state,
  execution,
  onRetry,
}: {
  state: ReceiptState;
  execution?: ExecuteResponse;
  onRetry: () => void;
}) {
  if (state.status === "loading") {
    return (
      <div role="status" className="flex items-center gap-3 text-xs text-ink-400">
        <Spinner /> Fetching receipt and verifying signature
      </div>
    );
  }
  if (state.status === "error") {
    return <ErrorBanner title="Receipt unavailable" message={state.message} onRetry={onRetry} />;
  }
  const { receipt, verification } = state;
  return (
    <>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <VerdictTile
          label="Ed25519 signature"
          ok={verification.signature_valid}
          okText="VERIFIED"
          badText="INVALID"
          badTone="threat"
        />
        <VerdictTile
          label="Rekor transparency log"
          ok={verification.rekor_verified}
          okText="ANCHORED"
          badText="Not anchored yet"
          badTone="pause"
        />
      </div>
      <ClientVerify receipt={receipt} />
      <PythonVerify receipt={receipt} />
      {execution?.stage_timings_ms ? (
        <Section label="Latency waterfall">
          <LatencyWaterfall timings={execution.stage_timings_ms} />
        </Section>
      ) : null}
      {execution?.vault_trace ? (
        <Section label="Secret vault trace">
          <VaultTracePanel trace={execution.vault_trace} />
        </Section>
      ) : null}
      <div className="space-y-4">
        {verification.details ? <Field label="Verifier details" value={verification.details} mono={false} /> : null}
        <Field label="Receipt ID" value={receipt.receipt_id} />
        <Field label="Outcome" value={receipt.outcome} />
        <Field label="Created at" value={receipt.created_at} />
        <Field label="Input hash" value={receipt.input_hash} />
        <Field label="Output hash" value={receipt.output_hash} />
        {receipt.wellknown_receipt_id ? <Field label="Well-known receipt ID" value={receipt.wellknown_receipt_id} /> : null}
        <Field label="Public key (base64)" value={receipt.public_key_b64} />
        <Field label="Signature (base64)" value={receipt.signature_b64} />
      </div>
    </>
  );
}

/** Browser-side Ed25519 check over the canonical v1 bytes, with a one-digit tamper simulation. */
function ClientVerify({ receipt }: { receipt: ReceiptRecord }) {
  const [tamper, setTamper] = useState(false);
  const [run, setRun] = useState<{ receipt: ReceiptRecord; tamper: boolean; result: BrowserVerifyResult } | null>(null);
  const original = useMemo(() => canonicalReceiptV1(receipt), [receipt]);
  const site = tamper ? tamperCanonicalJson(original) : null;

  useEffect(() => {
    let cancelled = false;
    void verifyReceiptInBrowser(receipt, { tamper }).then((result) => {
      if (!cancelled) setRun({ receipt, tamper, result });
    });
    return () => {
      cancelled = true;
    };
  }, [receipt, tamper]);

  // Only show a result computed for this receipt and the current toggle position; a stale one would lie.
  const result = run !== null && run.receipt === receipt && run.tamper === tamper ? run.result : null;
  const tone: Tone = result === null ? "muted" : result.valid ? "safe" : "threat";
  const headline = result === null ? "CHECKING" : result.valid ? "VERIFIED" : site ? "TAMPER DETECTED" : "NOT VERIFIED";
  const engine = result === null ? "pending" : result.engine === "webcrypto" ? "WebCrypto" : "noble fallback";

  return (
    <section aria-label="Client-side WebCrypto verification" className="space-y-3 rounded-lg border border-ink-700 bg-ink-850 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-xs uppercase tracking-[0.16em] text-ink-400">
          Client-Side WebCrypto 1-Byte Tamper Test
        </span>
        <button
          type="button"
          aria-pressed={tamper}
          onClick={() => setTamper((value) => !value)}
          className={`tg-press ml-auto rounded-md border px-2.5 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal ${toneClasses(tamper ? "threat" : "muted")}`}
        >
          Simulate 1-Byte Tamper: {tamper ? "ON" : "OFF"}
        </button>
      </div>
      <p className="text-[13px] leading-5 text-ink-300">Flip one byte and watch the signature fail.</p>
      <div key={headline} className={`tg-state-flip rounded-lg border p-4 ${toneClasses(tone)}`} role="status" aria-live="polite">
        <div className="flex items-center justify-between gap-2">
          <div className="font-mono text-2xl font-black tracking-tight">{headline}</div>
          <span className="rounded border border-current/30 px-2 py-0.5 font-mono text-xs uppercase tracking-wider">
            {engine}
          </span>
        </div>
        {site ? (
          <div className="mt-1.5 font-mono text-xs text-ink-200">
            byte {site.index}: signed <span className="text-safe">{site.from}</span>, checked{" "}
            <span className="text-threat">{site.to}</span>
          </div>
        ) : (
          <div className="mt-1 text-xs text-ink-300">
            {result === null ? "Checking the canonical bytes." : result.valid ? "Canonical v1 bytes match the Ed25519 signature." : "The signature could not be verified. Do not trust this receipt."}
          </div>
        )}
      </div>
      <div>
        <div className="mb-1.5 text-xs uppercase tracking-[0.16em] text-ink-400">Canonical v1 JSON (checked bytes)</div>
        <pre className="tg-scroll max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md border border-ink-700 bg-ink-950 p-3 font-mono text-xs leading-5 text-ink-300">
          {site ? (
            <>
              {site.text.slice(0, site.index)}
              <mark className="rounded-sm bg-threat/40 px-0.5 text-threat">{site.to}</mark>
              {site.text.slice(site.index + 1)}
            </>
          ) : (
            original
          )}
        </pre>
        {site ? (
          <p className="mt-2 font-mono text-xs text-ink-300">
            byte {site.index}: <span className="text-safe">{site.from}</span> signed, <span className="text-threat">{site.to}</span> checked
          </p>
        ) : null}
      </div>
      <p className="text-xs leading-4 text-ink-400">
        The signature covers the original bytes. Flipping one hex digit of outputHash locally must therefore fail the check.
      </p>
    </section>
  );
}

/** One-line Python command that verifies the receipt offline with the embedded public key. */
function PythonVerify({ receipt }: { receipt: ReceiptRecord }) {
  const command = useMemo(() => pythonVerifyCommand(receipt), [receipt]);
  const [copy, setCopy] = useState<"idle" | "copied" | "failed">("idle");
  const copyTimer = useRef<number | undefined>(undefined);

  useEffect(
    () => () => {
      window.clearTimeout(copyTimer.current);
    },
    [],
  );

  const copyCommand = async () => {
    let ok = true;
    try {
      await navigator.clipboard.writeText(command);
    } catch {
      ok = false;
    }
    window.clearTimeout(copyTimer.current);
    setCopy(ok ? "copied" : "failed");
    if (ok) copyTimer.current = window.setTimeout(() => setCopy("idle"), COPY_FEEDBACK_MS);
  };

  return (
    <section aria-label="Offline Python verification" className="space-y-2">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-xs uppercase tracking-[0.16em] text-ink-400">Verify offline in Python</span>
        <span
          role="status"
          aria-live="polite"
          className={`min-h-4 text-xs ${copy === "failed" ? "text-pause" : "text-safe"}`}
        >
          {copy === "copied" ? "Copied to clipboard" : copy === "failed" ? "Clipboard unavailable. Select the command below to copy." : ""}
        </span>
        <Button variant="ghost" className="ml-auto" onClick={() => void copyCommand()} title="Copy the one-line verify command">
          Copy command
        </Button>
      </div>
      <pre className="tg-scroll overflow-x-auto whitespace-pre rounded-md border border-ink-700 bg-ink-950 p-3 font-mono text-xs leading-5 text-ink-300">
        {command}
      </pre>
    </section>
  );
}

function Section({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-2">
      <div className="text-xs uppercase tracking-[0.16em] text-ink-400">{label}</div>
      {children}
    </div>
  );
}

function VerdictTile({
  label,
  ok,
  okText,
  badText,
  badTone,
}: {
  label: string;
  ok: boolean;
  okText: string;
  badText: string;
  badTone: Tone;
}) {
  const tone: Tone = ok ? "safe" : badTone;
  return (
    <div className={`rounded-lg border p-4 ${toneClasses(tone)}`}>
      <div className="text-xs uppercase tracking-[0.16em] text-ink-400">{label}</div>
      <div className="mt-1 font-mono text-lg font-bold">{ok ? okText : badText}</div>
    </div>
  );
}

function Field({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-xs uppercase tracking-[0.16em] text-ink-400">{label}</div>
      <div className={`mt-1 break-all text-xs text-ink-100 ${mono ? "font-mono" : ""}`}>{value}</div>
    </div>
  );
}
