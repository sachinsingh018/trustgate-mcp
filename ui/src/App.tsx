import { useCallback, useRef, useState, type KeyboardEvent } from "react";
import { api, errorMessage } from "./api";
import { AuthProvider, useAuth } from "./auth";
import HeroStrip from "./components/HeroStrip";
import AttackPlayground from "./components/AttackPlayground";
import AgentChatCard from "./components/AgentChatCard";
import QueueLedger from "./components/QueueLedger";
import SmartRouter from "./components/SmartRouter";
import RedBlueChart from "./components/RedBlueChart";
import McpScanPanel from "./components/McpScanPanel";
import RaceCard from "./components/RaceCard";
import TrifectaChain from "./components/TrifectaChain";
import { ErrorBanner, SegmentedControl, useDebouncedCallback, usePoll, type SegmentOption } from "./components/ui";

export type WorkspaceTab = "demo" | "scan" | "oversight" | "research";
type DemoMode = "single" | "race" | "trifecta";

interface TabDef {
  id: WorkspaceTab;
  label: string;
  helper: string;
}

const TABS: readonly TabDef[] = [
  {
    id: "demo",
    label: "Live Demo",
    helper: "Test a tool call, compare it with raw MCP, or trace an attack across three calls.",
  },
  {
    id: "scan",
    label: "Scan Your mcp.json",
    helper: "Paste your agent's MCP config and get an A to F trust grade for every server.",
  },
  {
    id: "oversight",
    label: "Human review",
    helper: "Humans approve or reject held calls; every decision lands in a tamper-evident ledger.",
  },
  {
    id: "research",
    label: "Research & Proof",
    helper: "Compare routing policies and inspect the attacks that passed or failed each evaluation.",
  },
];

const DEMO_MODES: readonly SegmentOption<DemoMode>[] = [
  { value: "race", label: "Unprotected vs. TrustGate Race" },
  { value: "single", label: "Single Attack" },
  { value: "trifecta", label: "Lethal Trifecta Chain" },
];

/** Background badge polling is slow on purpose; tab panels poll their own data only while visible. */
const PENDING_POLL_MS = 25000;
/** Bursts of ledger changes (for example a 6-attack sweep) collapse into one refresh. */
const LEDGER_DEBOUNCE_MS = 800;

function tabFromHash(): WorkspaceTab {
  const hash = window.location.hash.slice(1);
  return TABS.some((t) => t.id === hash) ? (hash as WorkspaceTab) : "demo";
}

export default function App() {
  return (
    <AuthProvider>
      <Shell />
    </AuthProvider>
  );
}

function Shell() {
  const { token } = useAuth();
  const [ledgerTick, setLedgerTick] = useState(0);
  // The race tells the whole story in one picture, so it is the first thing a visitor sees.
  const [demoMode, setDemoMode] = useState<DemoMode>("race");
  const [activeTab, setActiveTabState] = useState<WorkspaceTab>(tabFromHash);
  // Keep the tab in the URL hash so links and reloads land on the same section.
  const setActiveTab = useCallback((tab: WorkspaceTab) => {
    setActiveTabState(tab);
    window.history.replaceState(null, "", tab === "demo" ? window.location.pathname : `#${tab}`);
  }, []);
  const tabRefs = useRef<Partial<Record<WorkspaceTab, HTMLButtonElement | null>>>({});

  const onLedgerChange = useDebouncedCallback(
    useCallback(() => setLedgerTick((n) => n + 1), []),
    LEDGER_DEBOUNCE_MS,
  );
  const onOpenQueue = useCallback(() => {
    setActiveTab("oversight");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, [setActiveTab]);

  // One shared pending-queue poll feeds both the tab badge and the oversight panel.
  const pending = usePoll((s) => api.listQueue("pending", s), activeTab === "oversight" ? 15_000 : PENDING_POLL_MS, [ledgerTick]);
  const pendingCount = pending.error ? null : pending.data?.cases.length ?? null;
  const health = usePoll(api.health, 25_000);

  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    let next: number | null = null;
    if (event.key === "ArrowRight") next = (idx + 1) % TABS.length;
    else if (event.key === "ArrowLeft") next = (idx - 1 + TABS.length) % TABS.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = TABS.length - 1;
    if (next === null) return;
    event.preventDefault();
    const target = TABS[next];
    setActiveTab(target.id);
    tabRefs.current[target.id]?.focus();
  };

  const active = TABS.find((t) => t.id === activeTab) ?? TABS[0];

  return (
    <div className="min-h-screen">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-md focus:border focus:border-signal focus:bg-ink-900 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-signal"
      >
        Skip to main content
      </a>

      <div className="mx-auto flex max-w-[1440px] flex-col gap-5 px-5 py-5 lg:px-8">
        <HeroStrip health={health} />
        {health.error ? (
          <ErrorBanner title="API unavailable" message={errorMessage(health.error)} onRetry={health.reload} busy={health.loading} />
        ) : pending.error ? (
          <ErrorBanner title="Queue count unavailable" message={errorMessage(pending.error)} onRetry={pending.reload} busy={pending.loading} />
        ) : null}

        <div className="flex flex-col gap-3">
          <div
            role="tablist"
            aria-label="TrustGate sections"
            className="flex gap-1 overflow-x-auto overflow-y-hidden border-b border-ink-700/70"
          >
            {TABS.map((tab, idx) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  ref={(el) => {
                    tabRefs.current[tab.id] = el;
                  }}
                  id={`tab-${tab.id}`}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  aria-controls={`tabpanel-${tab.id}`}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => onTabKeyDown(e, idx)}
                  className={`-mb-px flex shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-4 py-3 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-signal ${
                    selected
                      ? "border-signal text-ink-100"
                      : "border-transparent text-ink-400 hover:text-ink-100"
                  }`}
                >
                  {tab.label}
                  {tab.id === "oversight" && pendingCount !== null && pendingCount > 0 ? (
                    <span
                      className="rounded-full bg-pause/15 px-2 py-0.5 font-mono text-xs text-pause"
                      aria-label={`${pendingCount} awaiting review`}
                    >
                      {pendingCount}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
          <p className="text-[13px] text-ink-400">{active.helper}</p>
        </div>

        <main id="main-content">
          {/* Panels stay mounted so their state survives tab switches; hidden panels skip their own polling. */}
          <div
            id="tabpanel-demo"
            role="tabpanel"
            aria-labelledby="tab-demo"
            hidden={activeTab !== "demo"}
            className="tg-tab-panel"
          >
            <div className="flex flex-col gap-5">
              <SegmentedControl className="tg-modes" label="Demo mode" options={DEMO_MODES} value={demoMode} onChange={setDemoMode} />
              <div id="demo-mode-single" hidden={demoMode !== "single"}>
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  <AttackPlayground
                    onLedgerChange={onLedgerChange}
                    onOpenQueue={onOpenQueue}
                    className="lg:col-span-7"
                  />
                  <AgentChatCard onLedgerChange={onLedgerChange} className="lg:col-span-5" />
                </div>
              </div>
              <div id="demo-mode-race" hidden={demoMode !== "race"}>
                <RaceCard backend={health.error ? undefined : health.data?.sandbox_backend} onLedgerChange={onLedgerChange} />
              </div>
              <div id="demo-mode-trifecta" hidden={demoMode !== "trifecta"}>
                <TrifectaChain onLedgerChange={onLedgerChange} />
              </div>
            </div>
          </div>

          <div
            id="tabpanel-scan"
            role="tabpanel"
            aria-labelledby="tab-scan"
            hidden={activeTab !== "scan"}
            className="tg-tab-panel"
          >
            <McpScanPanel />
          </div>

          <div
            id="tabpanel-oversight"
            role="tabpanel"
            aria-labelledby="tab-oversight"
            hidden={activeTab !== "oversight"}
            className="tg-tab-panel"
          >
            <QueueLedger
              token={token}
              ledgerTick={ledgerTick}
              onLedgerChange={onLedgerChange}
              pending={pending}
              active={activeTab === "oversight"}
            />
          </div>

          <div
            id="tabpanel-research"
            role="tabpanel"
            aria-labelledby="tab-research"
            hidden={activeTab !== "research"}
            className="tg-tab-panel"
          >
            <div className="flex flex-col gap-5">
              <SmartRouter active={activeTab === "research"} />
              <RedBlueChart token={token} onLedgerChange={onLedgerChange} active={activeTab === "research"} />
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
