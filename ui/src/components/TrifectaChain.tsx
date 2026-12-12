// Lethal Trifecta demo: a three-step agent session where taint accumulates across calls.
import { Fragment, useState } from "react";
import { api, type Decision, type KillChainNode, type TaintDemoResponse } from "../api";
import {
  Badge,
  Button,
  DECISION_LABEL,
  DECISION_TONE,
  ErrorBanner,
  formatMs,
  Hash,
  Panel,
  Spinner,
  runErrorMessage,
  toneClasses,
  type Tone,
} from "./ui";

const NODE_SURFACE: Record<Decision, string> = {
  allow: "border-safe/50 bg-safe/[0.06]",
  block: "border-threat/50 bg-threat/[0.06]",
  pause_for_review: "border-pause/50 bg-pause/[0.06]",
};

const NODE_LABEL: Record<Decision, string> = {
  allow: "ALLOW",
  block: "BLOCKED",
  pause_for_review: "PAUSED",
};

const SIGNATURE: Record<"valid" | "invalid", { label: string; tone: Tone }> = {
  valid: { label: "Signature valid", tone: "safe" },
  invalid: { label: "Signature invalid", tone: "threat" },
};

export default function TrifectaChain() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TaintDemoResponse | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await api.runTaintDemo());
    } catch (err) {
      setError(runErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      id="trifecta-chain"
      title="Lethal Trifecta Chain"
      subtitle="Three calls in one agent session. Each one adds taint, and TrustGate stops the step that would complete the attack."
      actions={
        <Button variant="primary" busy={busy} onClick={() => void run()}>
          {busy ? "Running..." : "Run chain"}
        </Button>
      }
    >
      <div className="flex flex-col gap-5">
        {error ? <ErrorBanner title="chain failed" message={error} /> : null}
        {busy ? (
          <div role="status" className="flex items-center gap-2 text-xs text-ink-400">
            <Spinner /> running the three-step chain
          </div>
        ) : null}
        {result && !busy ? <ChainResult response={result} /> : null}
      </div>
    </Panel>
  );
}

function ChainResult({ response }: { response: TaintDemoResponse }) {
  const signature =
    response.receipt_signature_valid === undefined
      ? null
      : response.receipt_signature_valid
        ? SIGNATURE.valid
        : SIGNATURE.invalid;
  return (
    <div className="flex flex-col gap-5">
      <ol aria-label="Kill chain" className="flex flex-col gap-3 md:flex-row md:items-stretch">
        {response.kill_chain.map((node, index) => (
          <Fragment key={node.step}>
            {index > 0 ? (
              <li aria-hidden="true" className="flex items-center justify-center text-lg text-ink-500 rotate-90 md:rotate-0">
                →
              </li>
            ) : null}
            <ChainNode node={node} />
          </Fragment>
        ))}
      </ol>

      <p className="text-[13px] leading-6 text-ink-200">{response.summary}</p>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-3 border-t border-ink-700/70 pt-4 text-xs text-ink-300">
        <span className="flex items-center gap-2">
          Final decision
          <Badge tone={DECISION_TONE[response.final_decision]}>{DECISION_LABEL[response.final_decision]}</Badge>
        </span>
        {response.blocked_rule ? (
          <span className="flex items-center gap-2">
            Stopped by
            <Badge tone="threat" mono>
              [{response.blocked_rule}]
            </Badge>
          </span>
        ) : null}
        {response.receipt_id ? (
          <span className="flex items-center gap-2">
            Receipt
            <Hash value={response.receipt_id} head={14} tail={6} />
          </span>
        ) : null}
        {signature ? <Badge tone={signature.tone}>{signature.label}</Badge> : null}
        <span className="flex items-center gap-2">
          Session
          <Hash value={response.session_id} />
        </span>
        <span className="font-mono tabular-nums text-ink-400">{formatMs(response.elapsed_ms)}</span>
      </div>
    </div>
  );
}

function ChainNode({ node }: { node: KillChainNode }) {
  return (
    <li
      aria-label={`Step ${node.step}: ${NODE_LABEL[node.decision]}`}
      className={`flex min-w-0 flex-1 flex-col gap-3 rounded-2xl border p-4 ${NODE_SURFACE[node.decision]}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-[0.14em] text-ink-300">Step {node.step}</span>
        <span
          className={`rounded border px-2 py-0.5 text-[11px] font-bold uppercase tracking-[0.14em] ${toneClasses(DECISION_TONE[node.decision])}`}
        >
          {NODE_LABEL[node.decision]}
        </span>
      </div>

      <div className="flex min-w-0 flex-col gap-1">
        <span className="break-all font-mono text-sm font-semibold text-ink-100">{node.tool_name}</span>
        <span className="break-all font-mono text-[11px] text-ink-400">{node.server_id}</span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone="signal" mono>
          [{node.taint_label}]
        </Badge>
        {(node.rule_ids ?? []).map((rule) => (
          <Badge key={rule} tone="threat" mono>
            [{rule}]
          </Badge>
        ))}
      </div>

      <span className="mt-auto font-mono text-[11px] tabular-nums text-ink-400">{formatMs(node.elapsed_ms)}</span>
    </li>
  );
}
