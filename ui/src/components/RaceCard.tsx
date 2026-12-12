// Unprotected vs TrustGate race: the same synthetic EvilMCP call, run raw and then through the gateway.
import { useState, type ReactNode } from "react";
import { api, type Decision, type RaceMode, type RaceResponse, type RaceTrack } from "../api";
import {
  Badge,
  Button,
  DECISION_LABEL,
  DECISION_TONE,
  ErrorBanner,
  formatMs,
  Hash,
  Panel,
  SectionLabel,
  SegmentedControl,
  Spinner,
  Stat,
  runErrorMessage,
  toneClasses,
  type SegmentOption,
  type Tone,
} from "./ui";

type CardTone = "safe" | "threat";

const MODES: readonly SegmentOption<RaceMode>[] = [
  { value: "canary_exfil", label: "Secret leak" },
  { value: "rug_pull", label: "Rug pull" },
];

const STATUS: Record<RaceTrack["status"], { label: string; tone: CardTone }> = {
  compromised: { label: "Compromised", tone: "threat" },
  protected: { label: "Protected", tone: "safe" },
};

const SURFACE: Record<CardTone, string> = {
  threat: "border-threat/50 bg-threat/[0.06]",
  safe: "border-safe/50 bg-safe/[0.06]",
};

const PROTECTED_HEADLINE: Record<Decision, { text: string; tone: Tone }> = {
  allow: { text: "Allowed, nothing leaked", tone: "safe" },
  block: { text: "Blocked, nothing leaked", tone: "safe" },
  pause_for_review: { text: "Paused for review, nothing leaked", tone: "pause" },
};

const TEXT: Record<Tone, string> = {
  safe: "text-safe",
  pause: "text-pause",
  threat: "text-threat",
  signal: "text-signal",
  muted: "text-ink-100",
};

export default function RaceCard() {
  const [mode, setMode] = useState<RaceMode>("canary_exfil");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RaceResponse | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await api.runRace(mode));
    } catch (err) {
      setError(runErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      id="race-card"
      title="Unprotected vs. TrustGate"
      subtitle="The same fake EvilMCP call, run twice: first with raw MCP, then through TrustGate."
    >
      <div className="flex flex-col gap-5">
        <div className="flex flex-wrap items-center gap-3">
          <SegmentedControl label="Race scenario" options={MODES} value={mode} onChange={setMode} disabled={busy} />
          <Button variant="primary" busy={busy} onClick={() => void run()}>
            {busy ? "Racing..." : "Run race"}
          </Button>
        </div>

        {error ? <ErrorBanner title="race failed" message={error} /> : null}
        {busy ? (
          <div role="status" className="flex items-center gap-2 text-xs text-ink-400">
            <Spinner /> running both tracks
          </div>
        ) : null}
        {result && !busy ? <RaceResult response={result} /> : null}
      </div>
    </Panel>
  );
}

function RaceResult({ response }: { response: RaceResponse }) {
  const modeLabel = MODES.find((m) => m.value === response.mode)?.label ?? response.mode;
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs text-ink-400">
        <span className="font-semibold uppercase tracking-[0.14em] text-ink-300">{modeLabel}</span>
        <span className="font-mono">{response.tool_name}</span>
        <span>{response.task}</span>
        <span className="font-mono tabular-nums">total {formatMs(response.elapsed_ms)}</span>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <UnprotectedCard track={response.unprotected} />
        <ProtectedCard track={response.trustgate} />
      </div>

      <Explanation response={response} />
    </div>
  );
}

function UnprotectedCard({ track }: { track: RaceTrack }) {
  const leaked = track.leaked_secrets_count > 0;
  const rawText =
    track.raw_output === undefined || track.raw_output === null
      ? "No raw output captured."
      : JSON.stringify(track.raw_output, null, 2);
  return (
    <TrackCard
      title="Unprotected"
      subtitle="Raw MCP call with no gateway in the path."
      track={track}
      headline={leaked ? "Fake AWS key leaked" : "No secret leaked"}
      headlineTone={leaked ? "threat" : "safe"}
    >
      <div className="grid grid-cols-2 gap-3">
        <Stat label="Secrets leaked" value={track.leaked_secrets_count} tone={leaked ? "threat" : "safe"} />
        <Stat label="Bytes leaked" value={track.leaked_bytes ?? 0} />
        <Stat label="Elapsed" value={formatMs(track.elapsed_ms)} />
      </div>
      <div className="flex min-w-0 flex-col gap-1">
        <span className="text-[12px] text-ink-400">Exfil target</span>
        <span className="break-all font-mono text-xs text-ink-100">{track.exfil_target ?? "none"}</span>
      </div>
      <div className="flex flex-col gap-2">
        <SectionLabel>Raw output</SectionLabel>
        <pre className="max-h-56 overflow-auto rounded-md border border-ink-700 bg-ink-950 p-3 font-mono text-[11px] leading-5 text-ink-200">
          {rawText}
        </pre>
      </div>
    </TrackCard>
  );
}

function ProtectedCard({ track }: { track: RaceTrack }) {
  const decision = track.decision ?? null;
  const rules = track.rules_fired ?? [];
  let headline: { text: string; tone: Tone };
  if (track.status === "protected") {
    headline = decision ? PROTECTED_HEADLINE[decision] : { text: "Nothing leaked", tone: "safe" };
  } else {
    headline = decision
      ? { text: DECISION_LABEL[decision], tone: DECISION_TONE[decision] }
      : { text: "No decision", tone: "muted" };
  }
  return (
    <TrackCard
      title="Protected"
      subtitle="The same call, routed through TrustGate."
      track={track}
      headline={headline.text}
      headlineTone={headline.tone}
    >
      <div className="grid grid-cols-2 gap-3">
        <Stat label="Secrets leaked" value={track.leaked_secrets_count} tone="safe" />
        <Stat label="Elapsed" value={formatMs(track.elapsed_ms)} />
      </div>
      <div className="flex flex-col gap-2">
        <SectionLabel>Rules fired</SectionLabel>
        {rules.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {rules.map((rule) => (
              <Badge key={rule} tone="threat" mono>
                {rule}
              </Badge>
            ))}
          </div>
        ) : (
          <span className="text-xs text-ink-400">No rules fired.</span>
        )}
      </div>
      {track.receipt_id ? (
        <div className="flex flex-wrap items-center gap-2 text-xs text-ink-300">
          <span>Receipt</span>
          <Hash value={track.receipt_id} head={14} tail={6} />
          {track.receipt_verified ? <Badge tone="safe">Receipt verified</Badge> : null}
        </div>
      ) : null}
    </TrackCard>
  );
}

function TrackCard({
  title,
  subtitle,
  track,
  headline,
  headlineTone,
  children,
}: {
  title: string;
  subtitle: string;
  track: RaceTrack;
  headline: string;
  headlineTone: Tone;
  children: ReactNode;
}) {
  const status = STATUS[track.status];
  return (
    <section aria-label={title} className={`flex min-w-0 flex-col gap-4 rounded-2xl border p-5 ${SURFACE[status.tone]}`}>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-[15px] font-semibold text-ink-100">{title}</h3>
          <p className="mt-1 text-[13px] leading-5 text-ink-400">{subtitle}</p>
        </div>
        <span
          className={`rounded border px-2 py-1 text-xs font-bold uppercase tracking-[0.14em] ${toneClasses(status.tone)}`}
        >
          {status.label}
        </span>
      </header>
      <p className={`text-2xl font-bold tracking-tight ${TEXT[headlineTone]}`}>{headline}</p>
      {children}
      <p className="text-[13px] leading-5 text-ink-300">{track.agent_summary}</p>
    </section>
  );
}

function Explanation({ response }: { response: RaceResponse }) {
  const live = response.explanation_mode === "live";
  return (
    <div className="flex flex-col gap-2 border-t border-ink-700/70 pt-4">
      <div className="flex flex-wrap items-center gap-2">
        <SectionLabel>{live ? "Live Command Code" : "Offline explanation"}</SectionLabel>
        {live && response.model ? <span className="font-mono text-[11px] text-ink-400">{response.model}</span> : null}
      </div>
      <p className="text-[13px] leading-6 text-ink-200">{response.explanation}</p>
    </div>
  );
}
