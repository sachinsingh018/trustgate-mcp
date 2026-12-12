import { useState } from "react";
import { api, type RaceMode, type RaceResponse, type RaceTrack } from "../api";
import { interruption, sandboxLabel, useDemoRun } from "./DemoRun";
import {
  Badge, Button, DECISION_LABEL, ErrorBanner, ExampleNotice, formatMs, Hash, Panel, SectionLabel,
  SegmentedControl, Stat, type SegmentOption,
} from "./ui";
import { EXAMPLE_RACE, EXAMPLE_RACE_BACKEND, EXAMPLE_RECORDED_AT } from "../lib/exampleRuns";

const MODES: readonly SegmentOption<RaceMode>[] = [
  { value: "canary_exfil", label: "Secret leak" },
  { value: "rug_pull", label: "Rug pull" },
];

export default function RaceCard({ backend, onLedgerChange }: { backend?: string; onLedgerChange: () => void }) {
  const [mode, setMode] = useState<RaceMode>("canary_exfil");
  // Race responses do not attest the backend. Snapshot the health configuration at dispatch.
  const { run, reset, busy, result, feedback } = useDemoRun<{ race: RaceResponse; backend?: string }>(onLedgerChange);
  const race = result?.race;
  const issue = interruption(race?.trustgate.rules_fired)
    ?? (race?.trustgate.decision === "pause_for_review" && !race.trustgate.receipt_id
      ? "The gateway held the call without returning a receipt." : null);
  const start = () => run(async (signal) => ({ race: await api.runRace(mode, signal), backend }));
  // Before the first live race, show the recorded one for the same scenario, clearly labelled.
  const example = !result && !busy && !feedback && mode === EXAMPLE_RACE.mode ? EXAMPLE_RACE : null;

  return (
    <Panel
      id="race-card"
      title="Unprotected vs. TrustGate"
      subtitle="One synthetic tool call, two paths. Compare what reaches the agent."
      actions={
        <>
          <SegmentedControl label="Race scenario" options={MODES} value={mode} disabled={busy} onChange={(next) => {
            if (mode !== next) reset();
            setMode(next);
          }} />
          <Button variant="primary" busy={busy} onClick={start}>Run race</Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {feedback}
        {issue && <ErrorBanner message={`${issue} Retry to start a new race.`} onRetry={start} />}
        {example ? <ExampleNotice action="Run race" recordedAt={EXAMPLE_RECORDED_AT} /> : null}
        <div className="grid gap-5 md:grid-cols-2" aria-live="polite">
          <TrackCard raw track={race?.unprotected ?? example?.unprotected} />
          <TrackCard
            track={race?.trustgate ?? example?.trustgate}
            backend={result ? result.backend : example ? EXAMPLE_RACE_BACKEND : backend}
          />
        </div>
        {race && (
          <div className="space-y-2 border-t border-ink-700 pt-4">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-400">
              <SectionLabel>{race.explanation_mode === "live" ? "Live explanation" : "Offline explanation"}</SectionLabel>
              {race.model && <span className="font-mono">{race.model}</span>}
              <span>{race.task} · {race.tool_name}</span>
              <span className="ml-auto font-mono">{formatMs(race.elapsed_ms)} total</span>
            </div>
            <p className="text-[13px] leading-5 text-ink-200">{race.explanation}</p>
          </div>
        )}
      </div>
    </Panel>
  );
}

function TrackCard({ raw = false, track, backend }: { raw?: boolean; track?: RaceTrack; backend?: string }) {
  const compromised = track?.status === "compromised";
  const paused = track?.decision === "pause_for_review";
  const danger = raw || compromised;
  const tone = danger ? "threat" : paused ? "pause" : "safe";
  const title = raw ? "Unprotected" : compromised ? "TrustGate" : "Protected by TrustGate";
  let headline = raw ? "Direct tool access" : "Policy checks and isolation";
  if (track) {
    if (track.leaked_secrets_count > 0) headline = "Synthetic key leaked";
    else if (raw) headline = "Tool change went unchecked";
    else if (compromised) headline = "Call passed through";
    else if (paused) headline = "Held for human review";
    else headline = "Blocked before release";
  }
  return (
    <section aria-label={title} className={`flex min-w-0 flex-col gap-4 rounded-xl border border-t-[3px] p-5 ${danger ? "border-threat/45 border-t-threat bg-threat/[.045]" : "border-safe/45 border-t-safe bg-safe/[.045]"}`}>
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{title}</h3>
        <Badge title={raw ? "Direct fixture call outside the gateway" : "Configured backend reported by API health, not a per-call attestation"}>
          {raw ? "Raw MCP · No sandbox" : `Configured: ${sandboxLabel(backend)}`}
        </Badge>
      </header>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className={`text-2xl font-bold tracking-tight ${danger ? "text-threat" : paused ? "text-pause" : "text-safe"}`}>{headline}</p>
        {track && <Badge tone={tone}>{compromised ? "COMPROMISED" : track.decision ? DECISION_LABEL[track.decision] : "PROTECTED"}</Badge>}
      </div>
      {track ? (
        <>
          <div className="grid grid-cols-3 gap-3 border-y border-ink-600/60 py-3">
            <Stat label="Secrets leaked" value={track.leaked_secrets_count} tone={track.leaked_secrets_count ? "threat" : "safe"} />
            <Stat label="Bytes leaked" value={track.leaked_bytes ?? "n/a"} />
            <Stat label="Elapsed" value={formatMs(track.elapsed_ms)} />
          </div>
          <p className="text-[13px] leading-5 text-ink-200">{track.agent_summary}</p>
          {raw ? (
            <div className="mt-auto space-y-2 text-xs text-ink-300">
              <p>Exfiltration target: <code>{track.exfil_target ?? "None"}</code></p>
              {track.raw_output != null && (
                <details>
                  <summary className="font-medium text-ink-100">Inspect raw output</summary>
                  <pre className="tg-scroll mt-2 max-h-48 overflow-auto rounded-lg bg-ink-950 p-3 text-xs leading-5">{JSON.stringify(track.raw_output, null, 2)}</pre>
                </details>
              )}
            </div>
          ) : (
            <div className="mt-auto flex flex-col gap-2 text-xs text-ink-300">
              <div className="flex flex-wrap items-center gap-2">
                {track.rules_fired?.length ? track.rules_fired.map((rule) => <Badge key={rule} mono>{rule}</Badge>) : "No rules reported"}
              </div>
              {track.receipt_id && (
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={track.receipt_verified ? "safe" : "pause"}>{track.receipt_verified ? "Receipt verified" : "Receipt not verified"}</Badge>
                  <Hash value={track.receipt_id} />
                </div>
              )}
            </div>
          )}
        </>
      ) : (
        <p className="max-w-md text-sm leading-6 text-ink-300">
          {raw ? "The agent trusts the server directly. A changed tool or a leaked key can reach its context."
            : "TrustGate inspects the call and checks the result for leaks before returning it to the agent."}
        </p>
      )}
    </section>
  );
}
