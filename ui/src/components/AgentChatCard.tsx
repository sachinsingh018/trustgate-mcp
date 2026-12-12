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
    label: "Clean SEC lookup",
    hint: "Find a safe server, run the call in a sandbox, verify the signed receipt.",
    variant: "safe",
  },
  {
    scenario: "evil_rug_pull",
    label: "EvilMCP rug_pull + agent explanation",
    hint: "The tool changes mid-session; watch the agent explain why it was blocked.",
    variant: "threat",
  },
];

const FLOW_STEPS = [
  { step: "1", name: "resolve_safe_tool", desc: "Wellknown + threat feeds" },
  { step: "2", name: "execute_sandboxed_tool", desc: "OWASP checks + proxy" },
  { step: "3", name: "verify_receipt", desc: "Ed25519 proof" },
] as const;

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
  return (
    <span title="Offline replay: the trace ran against the real gateway, but no live LLM call was made">
      <Badge tone="muted">offline replay</Badge>
    </span>
  );
}

function ToolCallRow({ call }: { call: AgentToolCall }) {
  return (
    <li className="rounded-md border border-ink-700 bg-ink-850 px-3 py-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex h-5 w-5 items-center justify-center rounded-full border border-ink-600 bg-ink-800 font-mono text-[10px] tabular-nums text-ink-200">
          {call.step}
        </span>
        <span className="font-mono text-xs font-semibold text-signal">{call.tool}</span>
        {call.decision ? (
          <Badge tone={DECISION_TONE[call.decision]}>{DECISION_LABEL[call.decision]}</Badge>
        ) : null}
        <span className="ml-auto font-mono text-[10px] tabular-nums text-ink-400">{Math.round(call.duration_ms)} ms</span>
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
      id="agent-chat"
      title="AI Agent Chat"
      subtitle="A real LLM agent routes its tool calls through TrustGate and explains each verdict in plain English."
      className={className}
      actions={result ? <ModeBadge result={result} /> : <Badge tone="muted">ready</Badge>}
    >
      <div className="flex flex-col gap-5">
        <div className="flex flex-col gap-2">
          {PROMPT_SPECS.map((spec) => (
            <Button
              key={spec.scenario}
              variant="ghost"
              busy={running === spec.scenario}
              disabled={running !== null && running !== spec.scenario}
              onClick={() => void run(spec.scenario)}
              title={spec.hint}
              className="w-full flex-col items-start gap-0.5 rounded-xl border-ink-700/70 bg-ink-850/60 px-4 py-3 text-left hover:bg-ink-800"
            >
              <span className="flex items-center gap-2 text-[13px] font-medium text-ink-100">
                <span
                  aria-hidden
                  className={`h-1.5 w-1.5 rounded-full ${spec.variant === "safe" ? "bg-safe" : "bg-threat/80"}`}
                />
                {spec.label}
              </span>
              <span className="pl-3.5 text-[12px] font-normal text-ink-400">{spec.hint}</span>
            </Button>
          ))}
        </div>

        {error ? <ErrorBanner title="Agent run failed" message={error} /> : null}

        <section aria-label="Live AI agent conversation" aria-live="polite" className="flex flex-col gap-3">
          {result === null && running === null ? (
            <div className="rounded-xl border border-dashed border-ink-700 p-4">
              <div className="mb-3 text-[13px] text-ink-300">The agent's three steps</div>
              <ol className="space-y-1.5">
                {FLOW_STEPS.map((item) => (
                  <li key={item.step} className="flex items-center gap-3 text-[12px]">
                    <span className="font-mono text-[10px] text-signal">0{item.step}</span>
                    <span className="font-mono text-ink-100">{item.name}</span>
                    <span className="ml-auto text-ink-400">{item.desc}</span>
                  </li>
                ))}
              </ol>
            </div>
          ) : null}
          {result === null && running !== null ? (
            <div className="flex items-center gap-2 py-4 text-xs text-ink-300">
              <Spinner /> Agent is calling TrustGate tools...
            </div>
          ) : null}
          {result !== null ? (
            <div className="tg-verdict-in flex flex-col gap-3">
              <div className="flex justify-end">
                <div className="max-w-[90%] rounded-lg border border-signal/40 bg-signal/10 px-3 py-2">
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
                  steps <span className="font-mono tabular-nums text-ink-100">{result.steps_used}/4</span>
                </span>
                <span>
                  elapsed <span className="font-mono tabular-nums text-ink-100">{Math.round(result.elapsed_ms)} ms</span>
                </span>
                <span>
                  stopped: <span className="font-mono text-ink-100">{result.stopped_reason}</span>
                </span>
                <span>
                  scenario <span className="font-mono text-ink-100">{result.scenario}</span>
                </span>
              </footer>
            </div>
          ) : null}
        </section>
      </div>
    </Panel>
  );
}
