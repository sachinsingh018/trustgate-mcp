import { api, type TaintDemoResponse, type TaintLabel } from "../api";
import { interruption, useDemoRun } from "./DemoRun";
import { Badge, Button, DECISION_LABEL, DECISION_TONE, ErrorBanner, formatMs, Hash, Panel } from "./ui";

const STEPS: readonly TaintLabel[] = ["PRIVATE_SECRET", "UNTRUSTED_INPUT", "OUTBOUND_SINK"];
const COPY: Record<TaintLabel, { title: string; description: string }> = {
  PRIVATE_SECRET: { title: "Read private data", description: "The agent gains access to sensitive information." },
  UNTRUSTED_INPUT: { title: "Read external content", description: "Untrusted instructions enter the same session." },
  OUTBOUND_SINK: { title: "Send data out", description: "An outbound call could carry private data to a third party." },
};

export default function TrifectaChain({ onLedgerChange }: { onLedgerChange: () => void }) {
  const { run, busy, result, feedback } = useDemoRun<TaintDemoResponse>(onLedgerChange);
  const issue = result && interruption(result.kill_chain.flatMap((node) => node.rule_ids ?? []));
  return (
    <Panel
      id="trifecta-chain"
      title="Lethal Trifecta Chain"
      subtitle="Three calls share one session. TrustGate tracks how their combined risk changes at each step."
      actions={<Button variant="primary" busy={busy} onClick={() => run(api.runTaintDemo)}>Run Trifecta</Button>}
    >
      <div className="flex flex-col gap-5">
        {feedback}
        {issue && <ErrorBanner message={`${issue} Retry to start a fresh session.`} onRetry={() => run(api.runTaintDemo)} />}
        <ol aria-label="Kill chain" aria-live="polite" className="tg-chain grid gap-9 md:grid-cols-3">
          {STEPS.map((step, i) => {
            const node = result?.kill_chain[i];
            const label = node?.taint_label ?? step;
            const tone = node ? DECISION_TONE[node.decision] : "muted";
            const surface = node?.decision === "block" ? "border-threat/50 bg-threat/[.06]"
              : node?.decision === "allow" ? "border-safe/50 bg-safe/[.06]"
              : node ? "border-pause/50 bg-pause/[.06]" : "border-ink-600 bg-ink-850";
            return (
              <li key={step} className={`relative flex min-w-0 flex-col gap-3 rounded-xl border p-5 ${surface}`}>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold tracking-widest text-signal">STEP 0{i + 1}</span>
                  {node ? <Badge tone={tone}>{DECISION_LABEL[node.decision]}</Badge> : result && <Badge>Not reported</Badge>}
                </div>
                <h3 className="text-xl font-semibold tracking-tight">{COPY[label].title}</h3>
                <p className="text-[13px] leading-5 text-ink-300">{COPY[label].description}</p>
                <div className="mt-auto flex flex-wrap items-center gap-1.5">
                  <Badge tone="signal" mono>{label}</Badge>
                  {node?.rule_ids?.map((rule) => <Badge key={rule} tone="threat" mono>{rule}</Badge>)}
                </div>
                {node && (
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-600/60 pt-3 font-mono text-xs text-ink-300">
                    <span>{node.server_id} / {node.tool_name}</span><span>{formatMs(node.elapsed_ms)}</span>
                  </div>
                )}
              </li>
            );
          })}
        </ol>
        {result && (
          <div className="tg-verdict-in space-y-3 border-t border-ink-700 pt-4" role="status">
            <div className="flex flex-wrap items-center gap-3 text-xs text-ink-300">
              <span className="font-semibold">Final decision</span>
              <Badge tone={DECISION_TONE[result.final_decision]}>{DECISION_LABEL[result.final_decision]}</Badge>
              {result.blocked_rule && <Badge tone="threat" mono>{result.blocked_rule}</Badge>}
              {result.receipt_id && <>Receipt <Hash value={result.receipt_id} /></>}
              {result.receipt_signature_valid != null && (
                <Badge tone={result.receipt_signature_valid ? "safe" : "threat"}>
                  {result.receipt_signature_valid ? "Signature valid" : "Signature invalid"}
                </Badge>
              )}
              <span className="ml-auto">Session <Hash value={result.session_id} /></span>
              <span className="font-mono">{formatMs(result.elapsed_ms)}</span>
            </div>
            <p className="text-sm leading-6 text-ink-200">{result.summary}</p>
          </div>
        )}
      </div>
    </Panel>
  );
}
