import { useEffect, useRef, useState } from "react";
import { errorMessage } from "../api";
import { Button, ErrorBanner } from "./ui";

export function sandboxLabel(backend?: string) {
  switch (backend?.toLowerCase()) {
    case "sandcovery": return "Sandcovery Cloud VM";
    case "local": return "Local Sandbox";
    case "boxlite": return "BoxLite Sandbox";
    default: return "Sandbox not reported";
  }
}

export function interruption(rules: readonly string[] = []) {
  if (rules.includes("RULE_SANDBOX_TIMEOUT")) return "The sandbox timed out.";
  if (rules.includes("RULE_SANDBOX_ERROR")) return "The sandbox could not complete the call.";
  if (rules.includes("RULE_LLM_CHECKER_UNAVAILABLE")) return "The semantic checker did not respond.";
  return null;
}

const STAGES = ["Rules & Taint", "Cloud Sandbox VM", "Output & Canary Scan", "Ed25519 Receipt"];

// The API sends one final response, not a stream. Never infer a verdict or signature from elapsed time.
function Progress({ start, cancel }: { start: number; cancel: () => void }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setElapsed((performance.now() - start) / 1000), 100);
    return () => window.clearInterval(timer);
  }, [start]);
  const current = elapsed < 1 ? 0 : elapsed < 11.5 ? 1 : elapsed < 13 ? 2 : 3;
  return (
    <section aria-label="Run progress" className="@container rounded-xl border border-signal/30 bg-signal/[.04] p-4">
      <div className="mb-3 flex items-center gap-3 text-xs text-ink-300">
        <span role="status">{elapsed < 16 ? "Running · estimated stages" : "Waiting for the server"}</span>
        <span role="timer" className="ml-auto font-mono text-sm tabular-nums text-signal">{elapsed.toFixed(1)}s</span>
        <Button onClick={cancel} title="Stop waiting. Work already sent to the server may finish.">Cancel</Button>
      </div>
      <ol className="grid grid-cols-2 gap-2 @min-[37rem]:grid-cols-4">
        {STAGES.map((label, i) => (
          <li key={label} aria-current={current === i ? "step" : undefined} className={`border-t-[3px] pt-2 text-xs font-medium ${i === current ? "border-signal text-signal" : i < current ? "border-signal/50 text-ink-200" : "border-ink-600 text-ink-400"}`}>
            {i + 1}. {label}
          </li>
        ))}
      </ol>
    </section>
  );
}

/** Ref locks synchronously, even before React commits disabled controls. Only the owner may publish a result. */
export function useDemoRun<T>(onLedgerChange: () => void) {
  const owner = useRef<AbortController | null>(null);
  const [start, setStart] = useState<number | null>(null);
  const [result, setResult] = useState<T | null>(null);
  const [failure, setFailure] = useState<{ message: string; retry: () => void } | null>(null);
  useEffect(() => () => owner.current?.abort(), []);

  function reset() {
    setFailure(null);
    setResult(null);
  }
  async function run(task: (signal: AbortSignal) => Promise<T>) {
    if (owner.current) return;
    const controller = new AbortController();
    owner.current = controller;
    reset();
    setStart(performance.now());
    try {
      const response = await task(controller.signal);
      if (!controller.signal.aborted) setResult(response);
    } catch (err) {
      const message = controller.signal.aborted
        ? "Stopped waiting. The server may still finish the call. Check the ledger before retrying."
        : errorMessage(err);
      setFailure({ message, retry: () => run(task) });
    } finally {
      owner.current = null;
      setStart(null);
      onLedgerChange();
    }
  }
  const feedback = start !== null ? <Progress start={start} cancel={() => owner.current?.abort()} />
    : failure ? <ErrorBanner message={failure.message} onRetry={failure.retry} /> : null;
  return { run, reset, result, busy: start !== null, feedback };
}
