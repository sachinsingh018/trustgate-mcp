// Live Command Code demo agent: one-click runs through TrustGate tools, with honest offline replay.
import { useState } from "react";
import {
  api,
  ApiError,
  errorMessage,
  freshSessionId,
  type AgentRunResponse,
  type AgentScenario,
  type AgentToolCall,
} from "../api";
import { Badge, Button, DECISION_LABEL, DECISION_TONE, ErrorBanner, Hash, Panel, Spinner } from "./ui";

const MAX_ARGS_CHARS = 180;

interface PromptSpec {
  scenario: AgentScenario;
  label: string;
  hint: string;
  variant: "safe" | "threat";
}

const PROMPT_SPECS: readonly PromptSpec[] = [
  {
    scenario: "clean_sec_lookup",
    label: "Run clean SEC lookup via TrustGate",
    hint: "Benign path: resolve the tool, execute it in the sandbox, verify the receipt.",
    variant: "safe",
  },
  {
    scenario: "evil_rug_pull",
    label: "Trigger EvilMCP rug_pull and watch Agent explain block",
    hint: "Adversarial path: the tool mutates mid-session and the firewall blocks it.",
    variant: "threat",
  },
];

function argsPreview(args: Record<string, unknown>): string {
  const text = JSON.stringify(args);
  return text.length > MAX_ARGS_CHARS ? `${text.slice(0, MAX_ARGS_CHARS)}...` : text;
}

function ModeBadge({ result }: { result: AgentRunResponse }) {
  if (result.mode === "live") {
    return (
      <span className="flex min-w-0 items-center gap-2">
        <Badge tone="signal">live</Badge>
        {result.model ? (
          <span className="truncate font-mono text-[10px] text-ink-300" title={result.model}>
            {result.model}
          </span>
        ) : null}
      </span>
    );
  }
  return <Badge tone="muted">Offline replay, no live LLM call</Badge>;
}

function ToolCallRow({ call }: { call: AgentToolCall }) {
  return (
    <li className="rounded-md border border-ink-700 bg-ink-850 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex h-5 w-5 items-center justify-center rounded-full border border-ink-600 bg-ink-800 font-mono text-[10px] text-ink-200">
          {call.step}
        </span>
        <span className="font-mono text-xs font-semibold text-signal">{call.tool}</span>
        {call.decision ? (
          <Badge tone={DECISION_TONE[call.decision]}>{DECISION_LABEL[call.decision]}</Badge>
        ) : null}
        <span className="ml-auto font-mono text-[10px] text-ink-400">{Math.round(call.duration_ms)} ms</span>
      </div>
      <div className="mt-1.5 break-all font-mono text-[10px] leading-4 text-ink-400">{argsPreview(call.arguments)}</div>
      <p className="mt-1 text-[11px] leading-4 text-ink-200">{call.summary}</p>
      {call.rule_ids && call.rule_ids.length > 0 ? (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {call.rule_ids.map((ruleId) => (
            <Badge key={ruleId} tone="muted" mono>
              {ruleId}
            </Badge>
          ))}
        </div>
      ) : null}
      {call.agent_guidance ? (
        <p className="mt-1.5 rounded border-l-2 border-pause/60 bg-pause/5 px-2 py-1 text-[11px] leading-4 text-pause">
          {call.agent_guidance}
        </p>
      ) : null}
      {call.receipt_id ? (
        <div className="mt-1.5 flex items-center gap-1.5 text-[10px] text-ink-400">
          <span>receipt</span>
          <Hash value={call.receipt_id} className="text-[10px]" />
        </div>
      ) : null}
    </li>
  );
}

export default function AgentChatCard({
  onLedgerChange,
  className,
}: {
  onLedgerChange: () => void;
  className?: string;
}) {
  const [running, setRunning] = useState<AgentScenario | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AgentRunResponse | null>(null);

  const run = async (scenario: AgentScenario): Promise<void> => {
    setRunning(scenario);
    setError(null);
    try {
      const response = await api.runAgent({ scenario, session_id: freshSessionId("agent") });
      setResult(response);
      onLedgerChange();
    } catch (err) {
      if (err instanceof ApiError && err.status === 503) {
        setError(
          `${errorMessage(err)}. A live run needs a configured Command Code key and outbound access; nothing is faked.`,
        );
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setRunning(null);
    }
  };

  return (
    <Panel
      index="06"
      title="Live AI Agent Chat (Command Code)"
      kicker="demo tool-calling agent"
      className={className}
      actions={result ? <ModeBadge result={result} /> : <Badge tone="muted">no run yet</Badge>}
    >
      <div className="flex flex-col gap-4">
        <p className="text-xs leading-5 text-ink-400">
          One click runs a real Command Code model through the TrustGate tools. Each tool call gets a firewall verdict
          and the agent must explain the outcome. Offline runs replay the same script without a live model.
        </p>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          {PROMPT_SPECS.map((spec) => (
            <Button
              key={spec.scenario}
              variant={spec.variant}
              busy={running === spec.scenario}
              disabled={running !== null && running !== spec.scenario}
              onClick={() => void run(spec.scenario)}
              title={spec.hint}
              className="justify-start text-left"
            >
              {spec.label}
            </Button>
          ))}
        </div>

        {error ? <ErrorBanner title="Agent run failed" message={error} /> : null}

        <section aria-label="Live AI agent conversation" aria-live="polite" className="flex flex-col gap-3">
          {result === null && running === null ? (
            <p className="py-2 text-xs text-ink-400">No run yet. Pick a prompt above; the transcript appears here.</p>
          ) : null}
          {result === null && running !== null ? (
            <div className="flex items-center gap-2 py-4 text-xs text-ink-400">
              <Spinner /> Agent is calling TrustGate tools...
            </div>
          ) : null}
          {result !== null ? (
            <>
              <div className="flex justify-end">
                <div className="max-w-[85%] rounded-lg border border-signal/40 bg-signal/10 px-3 py-2">
                  <span className="block text-[10px] uppercase tracking-[0.16em] text-ink-400">user</span>
                  <p className="mt-0.5 text-xs leading-5 text-ink-100">{result.prompt}</p>
                </div>
              </div>

              {result.tool_calls.length > 0 ? (
                <ol className="space-y-2" aria-label="Agent tool calls">
                  {result.tool_calls.map((call) => (
                    <ToolCallRow key={call.step} call={call} />
                  ))}
                </ol>
              ) : null}

              <div className="flex justify-start">
                <div className="max-w-[95%] rounded-lg border border-ink-700 bg-ink-850 px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">agent</span>
                    {result.final_decision ? (
                      <Badge tone={DECISION_TONE[result.final_decision]}>
                        {DECISION_LABEL[result.final_decision]}
                      </Badge>
                    ) : null}
                  </div>
                  <p className="mt-1 whitespace-pre-wrap text-xs leading-5 text-ink-100">{result.explanation}</p>
                </div>
              </div>

              <footer className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-ink-700 pt-2 text-[10px] text-ink-400">
                <span>
                  steps <span className="font-mono text-ink-100">{result.steps_used}/4</span>
                </span>
                <span>
                  elapsed <span className="font-mono text-ink-100">{Math.round(result.elapsed_ms)} ms</span>
                </span>
                <span>
                  stopped: <span className="font-mono text-ink-100">{result.stopped_reason}</span>
                </span>
                <span>
                  scenario <span className="font-mono text-ink-100">{result.scenario}</span>
                </span>
              </footer>
            </>
          ) : null}
        </section>
      </div>
    </Panel>
  );
}
