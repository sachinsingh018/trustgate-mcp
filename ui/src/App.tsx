import { useCallback, useState } from "react";
import { initialAdminToken, storeAdminToken } from "./api";
import HeroStrip from "./components/HeroStrip";
import AttackPlayground from "./components/AttackPlayground";
import SmartRouter from "./components/SmartRouter";
import RedBlueChart from "./components/RedBlueChart";
import AgentChatCard from "./components/AgentChatCard";
import QueueLedger from "./components/QueueLedger";
import McpScanPanel from "./components/McpScanPanel";

export default function App() {
  const [token, setToken] = useState<string>(() => initialAdminToken());
  // Bumped after any call that appends to the audit ledger or queue so panel 5 refetches at once.
  const [ledgerTick, setLedgerTick] = useState(0);

  const onTokenChange = useCallback((next: string) => {
    setToken(next);
    storeAdminToken(next);
  }, []);
  const onLedgerChange = useCallback(() => setLedgerTick((n) => n + 1), []);

  return (
    <div className="tg-grid min-h-screen">
      <div className="mx-auto flex max-w-[1600px] flex-col gap-4 px-4 py-4 lg:px-6">
        <HeroStrip token={token} onTokenChange={onTokenChange} />
        <main className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <AttackPlayground token={token} onLedgerChange={onLedgerChange} className="xl:col-span-7" />
          <QueueLedger
            token={token}
            ledgerTick={ledgerTick}
            onLedgerChange={onLedgerChange}
            className="xl:col-span-5"
          />
          <SmartRouter className="xl:col-span-7" />
          <RedBlueChart token={token} onLedgerChange={onLedgerChange} className="xl:col-span-5" />
          <AgentChatCard onLedgerChange={onLedgerChange} className="xl:col-span-12" />
          <McpScanPanel className="xl:col-span-12" />
        </main>
        <footer className="pb-2 text-center font-mono text-[10px] text-ink-400">
          TrustGate MCP · zero-trust firewall · fail closed · every verdict signed and hash-chained
        </footer>
      </div>
    </div>
  );
}
