// Research section A: live Wellknown discovery ranked by the Cancellation-Free SquareCB router.
import { useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, errorMessage, type CandidateServer, type ThreatFinding } from "../api";
import { Badge, Button, Empty, ErrorBanner, FindingBadge, Panel, Spinner, pct, usePoll, type Tone } from "./ui";
import AblationChart from "./AblationChart";

const PRESETS = ["SEC filings", "sanctions screening", "weather alerts", "browser automation"] as const;
const DEFAULT_NEED = "SEC filings";
const RESOLVE_LIMIT = 5;
const RISK_BUDGET = 0.25;
const PAPER_URL = "https://arxiv.org/abs/2611.21880v2";

interface ThreatFeed {
  label: string;
  pattern: RegExp;
}

const THREAT_FEEDS: readonly ThreatFeed[] = [
  { label: "OSV", pattern: /osv/i },
  { label: "CISA KEV", pattern: /kev|cisa/i },
  { label: "Shodan", pattern: /shodan/i },
];

/** Counts findings per threat feed (matched on source or rule id); findings no feed claims are returned as `other`. */
function summarizeThreats(findings: ThreatFinding[]) {
  const feeds = THREAT_FEEDS.map((feed) => ({ label: feed.label, count: 0 }));
  const other: ThreatFinding[] = [];
  for (const finding of findings) {
    const text = `${finding.source} ${finding.rule_id}`;
    const index = THREAT_FEEDS.findIndex((feed) => feed.pattern.test(text));
    if (index === -1) other.push(finding);
    else feeds[index].count += 1;
  }
  return { feeds, other };
}

function endpointHost(url: string | null | undefined): string {
  if (!url) return "no endpoint";
  try {
    return new URL(url).host;
  } catch {
    return "unparseable endpoint";
  }
}

function trustTone(score: number): Tone {
  if (score >= 0.7) return "safe";
  if (score >= 0.4) return "pause";
  return "threat";
}

const BAR_CLASS: Record<Tone, string> = {
  safe: "bg-safe",
  pause: "bg-pause",
  threat: "bg-threat",
  signal: "bg-signal",
  muted: "bg-ink-400",
};

function Meter({ label, value, text, tone }: { label: string; value: number | null; text: string; tone: Tone }) {
  const width = value === null ? 0 : Math.max(0, Math.min(1, value)) * 100;
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <div className="flex items-baseline justify-between gap-2 text-[12px] text-ink-400">
        <span>{label}</span>
        <span className="font-mono text-xs text-ink-100">{text}</span>
      </div>
      <div
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={value ?? undefined}
        aria-valuetext={text}
        className="tg-track-3d h-2 w-full overflow-hidden rounded-full bg-ink-800"
      >
        <div className={`tg-bar-3d h-full rounded-full ${BAR_CLASS[tone]}`} style={{ width: `${width}%` }} />
      </div>
    </div>
  );
}

function Figure({ label, text }: { label: string; text: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <span className="text-[12px] text-ink-400">{label}</span>
      <span className="font-mono text-xs text-ink-100">{text}</span>
    </div>
  );
}

function CandidateCard({ rank, candidate, showDetails }: { rank: number; candidate: CandidateServer; showDetails: boolean }) {
  const threats = summarizeThreats(candidate.findings);
  const blocked = candidate.blocked === true;
  const routing = candidate.routing_probability ?? null;
  return (
    <li
      className={`flex flex-col gap-3 rounded-xl border bg-ink-850/50 p-4 ${blocked ? "border-threat/40" : "border-ink-700/60"}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs text-ink-400">#{rank}</span>
        <span className="text-sm font-semibold text-ink-100">{candidate.name}</span>
        <span className="font-mono text-xs text-signal">{candidate.handle}</span>
        <Badge>{candidate.status}</Badge>
        {blocked ? (
          <Badge tone="threat" mono>
            BLOCKED
          </Badge>
        ) : null}
        <span className="ml-auto truncate font-mono text-xs text-ink-400">
          {endpointHost(candidate.endpoint_url)}
        </span>
      </div>

      <div className={`grid gap-4 ${showDetails ? "grid-cols-2 sm:grid-cols-4" : "grid-cols-2"}`}>
        <Meter
          label="trust"
          value={candidate.trust_score}
          text={candidate.trust_score.toFixed(2)}
          tone={trustTone(candidate.trust_score)}
        />
        <Meter
          label="routing"
          value={routing}
          text={routing === null ? "n/a" : pct(routing)}
          tone="signal"
        />
        {showDetails ? (
          <>
            <Figure
              label="active mu"
              text={candidate.active_mu == null ? "n/a" : candidate.active_mu.toFixed(3)}
            />
            <Figure
              label="predicted cost"
              text={candidate.predicted_cost == null ? "n/a" : candidate.predicted_cost.toFixed(3)}
            />
          </>
        ) : null}
      </div>

      <div className="flex flex-wrap gap-1.5">
        {threats.feeds.map((feed) =>
          feed.count > 0 ? (
            <Badge key={feed.label} tone="threat" mono>
              {feed.label} {feed.count}
            </Badge>
          ) : (
            <Badge key={feed.label} tone="safe">
              {feed.label} clear
            </Badge>
          ),
        )}
        {threats.other.map((finding, i) => (
          <FindingBadge key={`${finding.source}:${finding.rule_id}:${i}`} finding={finding} />
        ))}
      </div>
    </li>
  );
}

export default function SmartRouter({ className, active }: { className?: string; active: boolean }) {
  const [draft, setDraft] = useState(DEFAULT_NEED);
  const [query, setQuery] = useState<{ need: string }>({ need: DEFAULT_NEED });
  const [showDetails, setShowDetails] = useState(false);

  // usePoll aborts the in-flight request whenever `query` changes, so a newer submit cancels the previous one.
  const { data, error, loading, reload } = usePoll(
    (signal) =>
      api.resolve(
        { need: query.need, limit: RESOLVE_LIMIT, require_live: true, risk_budget: RISK_BUDGET },
        signal,
      ),
    null,
    [query],
    active,
  );

  const runQuery = (need: string) => {
    const trimmed = need.trim();
    if (!trimmed || (loading && trimmed === query.need)) return;
    setDraft(trimmed);
    setQuery({ need: trimmed });
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    runQuery(draft);
  };

  const failClosed = error instanceof ApiError && error.status === 503;

  let results: ReactNode;
  if (failClosed) {
    results = (
      <ErrorBanner
        title="Live discovery unavailable"
        message="Wellknown did not respond. TrustGate did not route the call."
        onRetry={reload}
        busy={loading}
      />
    );
  } else if (error) {
    results = <ErrorBanner title="Resolve failed" message={errorMessage(error)} onRetry={reload} busy={loading} />;
  } else if (!data) {
    results = (
      <div role="status" className="flex items-center gap-2 text-xs text-ink-400">
        <Spinner /> Resolving live candidates. Discovery can take several seconds.
      </div>
    );
  } else if (data.candidates.length === 0) {
    results = (
      <Empty>No live server passed the hard blocks, so nothing is routed. Try a broader need or another preset.</Empty>
    );
  } else {
    results = (
      <div className={`flex flex-col gap-3 transition-opacity ${loading ? "opacity-60" : ""}`} aria-busy={loading || undefined}>
        {data.cached_snapshot ? (
          <ErrorBanner title="Cached live snapshot" message="Wellknown timed out. TrustGate reapplied the safety checks to the last live result." onRetry={reload} busy={loading} />
        ) : null}
        <p className="text-[13px] text-ink-400">
          {data.candidates.length} live {data.candidates.length === 1 ? "server" : "servers"} for{" "}
          <span className="text-ink-100">{data.query}</span>, safest and fastest first.
          {showDetails ? (
            <span className="ml-2 font-mono text-xs">
              limit {RESOLVE_LIMIT} · require_live · risk_budget {RISK_BUDGET}
            </span>
          ) : null}
        </p>
        {data.candidates.some((c) => !c.blocked && c.trust_score < 0.4) ? (
          <p className="rounded-lg border border-ink-700/70 bg-ink-950/60 px-3 py-2 text-[12px] leading-5 text-ink-300">
            Low trust is the finding, not a bug. These servers have no 30-day reliability record or verified owner on
            Wellknown (only 0.41% of indexed servers are claimed). TrustGate routes to them only inside the sandbox,
            behind the firewall, with a signed receipt for every call.
          </p>
        ) : null}
        <ol className="flex flex-col gap-3">
          {data.candidates.map((candidate, i) => (
            <CandidateCard key={candidate.id} rank={i + 1} candidate={candidate} showDetails={showDetails} />
          ))}
        </ol>
      </div>
    );
  }

  return (
    <Panel
      id="smart-router"
      title="Smart Router: Wellknown + SquareCB"
      subtitle={
        <>
          Finds live MCP servers for a need, drops unsafe ones, and routes to the best remaining server under a risk
          budget (
          <a
            href={PAPER_URL}
            target="_blank"
            rel="noreferrer"
            className="font-mono text-signal hover:underline focus-visible:outline-2 focus-visible:outline-signal"
          >
            arXiv:2611.21880v2
          </a>
          ).
        </>
      }
      actions={
        <>
          <button
            type="button"
            aria-expanded={showDetails}
            aria-controls="routing-evidence"
            onClick={() => setShowDetails((v) => !v)}
            className={`tg-press inline-flex items-center gap-3 rounded-lg border px-3 py-2 text-[13px] font-semibold ${
              showDetails ? "border-signal/50 bg-signal/10 text-signal" : "border-ink-edge text-ink-300 hover:text-ink-100"
            }`}
          >
            Ablation and math details
            <svg viewBox="0 0 16 16" width="16" height="16" aria-hidden className={`transition-transform ${showDetails ? "rotate-180" : ""}`}>
              <path d="m3 6 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="1.5" />
            </svg>
          </button>
        </>
      }
      className={className}
    >
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="flex flex-col gap-4 xl:col-span-7">
          <form onSubmit={onSubmit} className="flex flex-col gap-2">
            <div className="flex flex-col gap-2 sm:flex-row">
              <label htmlFor="smart-router-need" className="sr-only">
                Capability need
              </label>
              <input
                id="smart-router-need"
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder="describe the capability you need"
                spellCheck={false}
                className="min-w-0 flex-1 rounded-md border border-ink-edge bg-ink-950 px-3 py-1.5 font-mono text-xs text-ink-100 placeholder:text-ink-400 focus:border-signal focus-visible:outline-2 focus-visible:outline-signal"
              />
              <Button variant="primary" busy={loading && query.need === draft.trim()} disabled={!draft.trim()} onClick={() => runQuery(draft)}>
                Resolve
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((preset) => (
                <Button
                  key={preset}
                  variant={query.need === preset ? "primary" : "ghost"}
                  className="rounded-full px-3 py-1 font-normal"
                  onClick={() => runQuery(preset)}
                >
                  {preset}
                </Button>
              ))}
            </div>
          </form>

          {results}
        </div>

        <div id="routing-evidence" className="min-w-0 border-t border-ink-700/70 pt-5 xl:col-span-5 xl:border-l xl:border-t-0 xl:pl-6 xl:pt-0">
          <AblationChart showDetails={showDetails} active={active} />
        </div>
      </div>
    </Panel>
  );
}
