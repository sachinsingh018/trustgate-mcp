import { useEffect, useRef, useState } from "react";
import { api, errorMessage, type ReceiptRecord, type ReceiptVerifyResponse } from "../api";
import { ErrorBanner, Spinner, toneClasses, type Tone } from "./ui";

type ReceiptState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; receipt: ReceiptRecord; verification: ReceiptVerifyResponse };

interface ReceiptDrawerProps {
  receiptId: string;
  onClose: () => void;
}

/** Modal drawer that fetches a signed receipt and asks the server to verify it. Render outside Panel (backdrop-blur traps fixed children). */
export default function ReceiptDrawer({ receiptId, onClose }: ReceiptDrawerProps) {
  const [state, setState] = useState<ReceiptState>({ status: "loading" });
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    let cancelled = false;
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
  }, [receiptId]);

  useEffect(() => {
    closeRef.current?.focus();
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="receipt-drawer-title"
        className="tg-scroll flex h-full w-full max-w-xl flex-col overflow-y-auto border-l border-ink-700 bg-ink-900 shadow-[0_0_60px_-10px_rgb(0_0_0/0.9)]"
      >
        <header className="flex items-center gap-3 border-b border-ink-700 px-5 py-4">
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-[0.2em] text-ink-400">Signed verdict receipt</div>
            <h3 id="receipt-drawer-title" className="text-sm font-semibold uppercase tracking-[0.14em] text-ink-100">
              Ed25519 Receipt
            </h3>
          </div>
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            className="ml-auto rounded-md border border-ink-600 px-2 py-1 font-mono text-[11px] text-ink-300 hover:border-ink-400 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-signal"
          >
            Close (Esc)
          </button>
        </header>
        <div className="flex-1 space-y-5 p-5">
          <ReceiptBody state={state} />
        </div>
      </div>
    </div>
  );
}

function ReceiptBody({ state }: { state: ReceiptState }) {
  if (state.status === "loading") {
    return (
      <div className="flex items-center gap-3 text-xs text-ink-400">
        <Spinner /> Fetching receipt and verifying signature
      </div>
    );
  }
  if (state.status === "error") {
    return <ErrorBanner title="Receipt unavailable" message={state.message} />;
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
      <div className="text-[10px] uppercase tracking-[0.16em] text-ink-400">{label}</div>
      <div className="mt-1 font-mono text-lg font-bold">{ok ? okText : badText}</div>
    </div>
  );
}

function Field({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <div className="text-[10px] uppercase tracking-[0.16em] text-ink-400">{label}</div>
      <div className={`mt-1 break-all text-xs text-ink-100 ${mono ? "font-mono" : ""}`}>{value}</div>
    </div>
  );
}
