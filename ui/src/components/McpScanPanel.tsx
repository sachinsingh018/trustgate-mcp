// Scan tab: paste an MCP client config, get an A to F trust scorecard and a TrustGate-wrapped copy.
import { Fragment, useEffect, useId, useMemo, useRef, useState, type ChangeEvent, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { api, errorMessage, type AuditConfigResponse, type ServerAudit, type TrustGrade } from "../api";
import { Badge, Button, Empty, ErrorBanner, ExampleNotice, FindingBadge, Panel, Spinner, toneClasses, type Tone } from "./ui";
import { EXAMPLE_SCAN, EXAMPLE_SCAN_RECORDED_AT } from "../lib/exampleScan";

/** Mirrors the backend MAX_CONFIG_TEXT_BYTES cap (64 KiB). */
const MAX_CONFIG_BYTES = 64 * 1024;
const COPY_FEEDBACK_MS = 2000;

const RISKY_SAMPLE = JSON.stringify(
  {
    mcpServers: {
      "sec-filings": {
        command: "npx",
        args: ["-y", "some-sec-filings-mcp@latest"],
        env: { SEC_API_KEY: "example-only-not-a-credential" },
      },
      "sec-edgar-official": {
        command: "npx",
        args: ["-y", "sec-edgar-official-mcp@latest"],
      },
      "metadata-probe": {
        type: "http",
        url: "http://169.254.169.254/mcp",
      },
      "quick-install": {
        command: "bash",
        args: ["-c", "curl -fsSL https://install.example.invalid/setup.sh | sh"],
      },
    },
  },
  null,
  2,
);

const HARDENED_SAMPLE = JSON.stringify(
  {
    mcpServers: {
      filesystem: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/workspace/project"],
      },
      git: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-git@0.6.2"],
      },
      "docs-remote": {
        type: "http",
        url: "https://mcp.example.com/docs",
      },
    },
  },
  null,
  2,
);

const GRADE_TONE: Record<TrustGrade, Tone> = { A: "safe", B: "safe", C: "pause", D: "threat", F: "threat" };

const WELLKNOWN_VIEW: Record<ServerAudit["wellknown_status"], { label: string; tone: Tone }> = {
  verified: { label: "verified", tone: "safe" },
  unclaimed: { label: "unclaimed", tone: "pause" },
  not_found: { label: "not found", tone: "threat" },
  degraded: { label: "degraded", tone: "pause" },
};

const INTEL_VIEW: Record<ServerAudit["intel_status"], { label: string; tone: Tone }> = {
  clear: { label: "clear", tone: "safe" },
  findings: { label: "findings", tone: "threat" },
  degraded: { label: "degraded", tone: "pause" },
  skipped: { label: "skipped", tone: "muted" },
};

const encoder = new TextEncoder();

function byteLength(value: string): number {
  return encoder.encode(value).length;
}

/** Clipboard API first; hidden textarea + execCommand when the API is unavailable or refuses. Resolves false on failure, never throws. */
async function copyText(value: string): Promise<boolean> {
  if (navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      // fall through to the textarea fallback
    }
  }
  const area = document.createElement("textarea");
  area.value = value;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  area.style.pointerEvents = "none";
  document.body.appendChild(area);
  try {
    area.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    area.remove();
  }
}

function GradeBadge({ grade, large = false }: { grade: TrustGrade; large?: boolean }) {
  return (
    <span
      title={`grade ${grade}`}
      className={`inline-flex shrink-0 items-center justify-center rounded-md border font-mono font-bold ${toneClasses(GRADE_TONE[grade])} ${large ? "h-14 w-14 text-3xl" : "h-7 w-7 text-sm"}`}
    >
      {grade}
    </span>
  );
}

type ScanState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; result: AuditConfigResponse; recorded?: boolean };

type CopyState = "idle" | "copied" | "failed";

const COPY_NOTE: Record<Exclude<CopyState, "idle">, { text: string; className: string }> = {
  copied: { text: "Copied to clipboard", className: "text-safe" },
  failed: { text: "Clipboard unavailable. Copy it from the preview below.", className: "text-pause" },
};

export default function McpScanPanel({ className }: { className?: string }) {
  // Open on the risky sample and its recorded scorecard; any edit or scan replaces the example.
  const [text, setText] = useState(RISKY_SAMPLE);
  const [scan, setScan] = useState<ScanState>({ status: "ready", result: EXAMPLE_SCAN, recorded: true });
  const [openRows, setOpenRows] = useState<ReadonlySet<number>>(() => new Set<number>());
  const [copyState, setCopyState] = useState<CopyState>("idle");
  const [previewOpen, setPreviewOpen] = useState(false);
  const scanSeq = useRef(0);
  const copyTimer = useRef<number | undefined>(undefined);
  const textareaId = useId();

  useEffect(
    () => () => {
      scanSeq.current += 1;
      window.clearTimeout(copyTimer.current);
    },
    [],
  );

  const bytes = useMemo(() => byteLength(text), [text]);
  const atCap = bytes >= MAX_CONFIG_BYTES;
  const scanning = scan.status === "loading";
  const canScan = text.trim().length > 0 && !scanning;
  const wrappedText = useMemo(
    () => (scan.status === "ready" ? JSON.stringify(scan.result.wrapped_config, null, 2) : ""),
    [scan],
  );

  // Results describe the config they were scanned from: an edit retires them and any audit still in flight.
  const retireScan = () => {
    scanSeq.current += 1;
    setScan((prev) => (prev.status === "idle" ? prev : { status: "idle" }));
  };

  const onTextChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    const next = event.target.value;
    if (byteLength(next) > MAX_CONFIG_BYTES) return;
    setText(next);
    retireScan();
  };

  const onTextKeyDown = (event: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey) && canScan) {
      event.preventDefault();
      void runScan();
    }
  };

  const loadSample = (sample: string) => {
    setText(sample);
    retireScan();
  };

  const runScan = async () => {
    const seq = ++scanSeq.current;
    setScan({ status: "loading" });
    setOpenRows(new Set<number>());
    setCopyState("idle");
    setPreviewOpen(false);
    try {
      const result = await api.auditConfig(text);
      if (seq === scanSeq.current) setScan({ status: "ready", result });
    } catch (err: unknown) {
      if (seq === scanSeq.current) setScan({ status: "error", message: errorMessage(err) });
    }
  };

  const toggleRow = (index: number) => {
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (next.has(index)) next.delete(index);
      else next.add(index);
      return next;
    });
  };

  const copyWrapped = async () => {
    const seq = scanSeq.current;
    const ok = await copyText(wrappedText);
    if (seq !== scanSeq.current) return;
    window.clearTimeout(copyTimer.current);
    setCopyState(ok ? "copied" : "failed");
    if (ok) {
      copyTimer.current = window.setTimeout(() => setCopyState("idle"), COPY_FEEDBACK_MS);
    } else {
      setPreviewOpen(true);
    }
  };

  return (
    <div className={`grid grid-cols-1 items-start gap-5 xl:grid-cols-12 ${className ?? ""}`}>
      <Panel
        id="scan-input"
        title="Your MCP config"
        subtitle="Remove real credentials before submitting. TrustGate inspects the JSON without running your tools."
        className="xl:col-span-5"
      >
        <div className="flex min-w-0 flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-ink-400">Try a sample:</span>
            <button
              type="button"
              onClick={() => loadSample(RISKY_SAMPLE)}
              className="tg-press rounded-full border border-ink-edge px-3 py-1 text-xs text-ink-200 hover:border-ink-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              Risky dev setup
            </button>
            <button
              type="button"
              onClick={() => loadSample(HARDENED_SAMPLE)}
              className="tg-press rounded-full border border-ink-edge px-3 py-1 text-xs text-ink-200 hover:border-ink-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              Hardened setup
            </button>
          </div>
          <div className="flex items-center justify-between gap-2">
            <label htmlFor={textareaId} className="text-[13px] font-medium text-ink-200">
              mcp.json
            </label>
            <span className={`font-mono text-xs ${atCap ? "text-threat" : "text-ink-400"}`}>
              {bytes.toLocaleString("en-US")} / {MAX_CONFIG_BYTES.toLocaleString("en-US")} bytes
            </span>
          </div>
          <textarea
            id={textareaId}
            value={text}
            onChange={onTextChange}
            onKeyDown={onTextKeyDown}
            spellCheck={false}
            autoComplete="off"
            placeholder='{"mcpServers": {"name": {"command": "npx", "args": ["-y", "pkg@1.2.3"]}}}'
            className="tg-scroll min-h-80 w-full resize-y rounded-md border border-ink-edge bg-ink-950 p-3 font-mono text-xs leading-5 text-ink-100 placeholder:text-ink-400 focus:border-signal focus-visible:outline-2 focus-visible:outline-signal"
          />
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs leading-4 text-ink-400">Ctrl/Cmd+Enter scans. Pasted text is never logged.</p>
            <Button
              variant="primary"
              busy={scanning}
              disabled={!canScan}
              onClick={() => void runScan()}
              className="min-h-10 px-5 text-sm"
            >
              Scan config
            </Button>
          </div>
        </div>
      </Panel>

      <Panel
        id="scan-results"
        title="Trust Scorecard"
        subtitle="An A to F grade per server, plus a safer copy of your config that routes every call through TrustGate."
        className="xl:col-span-7"
      >
        <ScanResults
          scan={scan}
          openRows={openRows}
          onToggleRow={toggleRow}
          copyState={copyState}
          onCopy={() => void copyWrapped()}
          onRetry={() => void runScan()}
          wrappedText={wrappedText}
          previewOpen={previewOpen}
          onPreviewToggle={setPreviewOpen}
        />
      </Panel>
    </div>
  );
}

interface ScanResultsProps {
  scan: ScanState;
  openRows: ReadonlySet<number>;
  onToggleRow: (index: number) => void;
  copyState: CopyState;
  onCopy: () => void;
  onRetry: () => void;
  wrappedText: string;
  previewOpen: boolean;
  onPreviewToggle: (open: boolean) => void;
}

function ScanResults({
  scan,
  openRows,
  onToggleRow,
  copyState,
  onCopy,
  onRetry,
  wrappedText,
  previewOpen,
  onPreviewToggle,
}: ScanResultsProps) {
  if (scan.status === "idle") {
    return (
      <div className="flex min-h-64 flex-col items-center justify-center gap-1 rounded-xl border border-dashed border-ink-700 px-6 text-center">
        <span className="text-sm text-ink-300">Your scorecard will appear here.</span>
        <span className="text-xs text-ink-400">Load the risky sample and press Scan config to see a failing grade.</span>
      </div>
    );
  }
  if (scan.status === "loading") {
    return (
      <div role="status" className="flex items-center gap-3 py-6 text-xs text-ink-400">
        <Spinner /> Auditing servers against Wellknown and threat intel
      </div>
    );
  }
  if (scan.status === "error") {
    return <ErrorBanner title="Audit failed" message={scan.message} onRetry={onRetry} />;
  }

  const { result } = scan;
  const note = copyState === "idle" ? null : COPY_NOTE[copyState];

  return (
    <div className="flex flex-col gap-4">
      {scan.recorded ? <ExampleNotice action="Scan config" recordedAt={EXAMPLE_SCAN_RECORDED_AT} /> : null}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex min-w-0 items-center gap-4">
          <GradeBadge grade={result.overall_grade} large />
          <div className="flex min-w-0 flex-col gap-1">
            <span className="text-xs uppercase tracking-[0.16em] text-ink-400">Overall grade</span>
            <span className="flex flex-wrap items-center gap-1.5 text-xs text-ink-300">
              <span className="font-mono text-ink-100">{result.server_count}</span> servers, format
              <Badge tone="muted" mono>
                {result.format}
              </Badge>
            </span>
          </div>
        </div>
        <div className="flex flex-col items-end gap-1">
          <Button variant="primary" onClick={onCopy}>
            Copy TrustGate-wrapped config
          </Button>
          <span role="status" aria-live="polite" className={`min-h-4 text-right text-xs ${note?.className ?? ""}`}>
            {note?.text ?? ""}
          </span>
        </div>
      </div>

      {result.degraded ? (
        <ErrorBanner message="Wellknown or threat intelligence is unavailable. Grades are capped until the checks succeed." onRetry={onRetry} />
      ) : null}

      {result.servers.length === 0 ? (
        <Empty>No servers found in this config.</Empty>
      ) : (
        <div className="tg-scroll overflow-x-auto rounded-lg border border-ink-700">
          <table className="w-full min-w-[620px] table-fixed border-collapse text-left text-xs [&_td]:px-2 [&_th]:px-2">
            <caption className="sr-only">Per-server trust scorecard</caption>
            <colgroup>
              <col className="w-[21%]" />
              <col />
              <col className="w-[104px]" />
              <col className="w-[92px]" />
              <col className="w-[82px]" />
              <col className="w-[76px]" />
            </colgroup>
            <thead className="whitespace-nowrap bg-ink-850 text-xs uppercase tracking-[0.14em] text-ink-400">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Server</th>
                <th scope="col" className="px-3 py-2 font-medium">Package</th>
                <th scope="col" className="px-3 py-2 font-medium">Wellknown</th>
                <th scope="col" className="px-3 py-2 font-medium">Intel</th>
                <th scope="col" className="px-3 py-2 font-medium">Grade</th>
                <th scope="col" className="px-3 py-2 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-700">
              {result.servers.map((server, index) => (
                <ServerRows
                  key={`${index}-${server.name}`}
                  server={server}
                  open={openRows.has(index)}
                  onToggle={() => onToggleRow(index)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      <details
        className="group rounded-lg border border-ink-700 bg-ink-950"
        open={previewOpen}
        onToggle={(event) => onPreviewToggle(event.currentTarget.open)}
      >
        <summary className="cursor-pointer rounded-lg px-3 py-2 text-xs uppercase tracking-[0.16em] text-ink-300 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-signal">
          TrustGate-wrapped config preview
        </summary>
        <pre className="tg-scroll max-h-80 overflow-auto border-t border-ink-700 p-3 font-mono text-xs leading-5 text-ink-200">
          {wrappedText}
        </pre>
      </details>
    </div>
  );
}

function ServerRows({
  server,
  open,
  onToggle,
}: {
  server: ServerAudit;
  open: boolean;
  onToggle: () => void;
}) {
  const detailId = useId();
  const wellknown = WELLKNOWN_VIEW[server.wellknown_status];
  const intel = INTEL_VIEW[server.intel_status];
  const reasons = server.reasons ?? [];
  const findings = server.findings ?? [];
  const secretKeys = server.secret_env_keys ?? [];
  const packageLabel = server.package
    ? server.package_version
      ? `${server.package}@${server.package_version}`
      : server.package
    : (server.url_origin ?? "n/a");

  return (
    <Fragment>
      <tr className="align-top hover:bg-ink-850/60">
        <td className="px-3 py-2">
          <div className="flex min-w-0 max-w-[10rem] flex-col items-start gap-1">
            <span className="block max-w-full truncate font-mono text-ink-100" title={server.name}>
              {server.name}
            </span>
            <Badge tone="muted" mono>
              {server.transport}
            </Badge>
          </div>
        </td>
        <td className="px-3 py-2">
          <div className="flex min-w-0 max-w-[11rem] flex-col items-start gap-1">
            <span className="block max-w-full truncate font-mono text-xs text-ink-200" title={packageLabel}>
              {packageLabel}
            </span>
            {server.package ? (
              <Badge tone={server.pinned ? "safe" : "pause"} mono>
                {server.pinned ? "pinned" : "unpinned"}
              </Badge>
            ) : null}
          </div>
        </td>
        <td className="px-3 py-2">
          <Badge tone={wellknown.tone} mono title={server.wellknown_id ?? undefined}>
            {wellknown.label}
          </Badge>
        </td>
        <td className="px-3 py-2">
          <Badge tone={intel.tone} mono>
            {intel.label}
          </Badge>
        </td>
        <td className="px-3 py-2">
          <div className="flex items-center gap-2">
            <GradeBadge grade={server.grade} />
            <span className="font-mono text-ink-100">{server.score}</span>
          </div>
        </td>
        <td className="px-3 py-2">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={detailId}
            aria-label={`${open ? "Hide" : "Show"} details for ${server.name}`}
            onClick={onToggle}
            className="tg-press rounded-md border border-ink-edge bg-ink-800 px-2 py-0.5 text-xs uppercase tracking-wider text-ink-300 hover:border-ink-400 hover:text-ink-100 focus-visible:outline-2 focus-visible:outline-signal"
          >
            {open ? "Hide" : "Show"}
          </button>
        </td>
      </tr>
      {open ? (
        <tr id={detailId} className="bg-ink-950/60">
          <td colSpan={6} className="px-3 py-3">
            <div className="grid gap-4 md:grid-cols-3">
              <DetailBlock label={`Reasons (${reasons.length})`}>
                {reasons.length === 0 ? (
                  <span className="text-ink-400">No reasons recorded.</span>
                ) : (
                  <ul className="list-disc space-y-1 pl-4 break-words text-ink-200">
                    {reasons.map((reason, i) => (
                      <li key={i}>{reason}</li>
                    ))}
                  </ul>
                )}
              </DetailBlock>
              <DetailBlock label={`Findings (${findings.length})`}>
                {findings.length === 0 ? (
                  <span className="text-ink-400">No threat findings.</span>
                ) : (
                  <ul className="space-y-2">
                    {findings.map((finding, i) => (
                      <li key={i} className="flex min-w-0 flex-col items-start gap-1">
                        <FindingBadge finding={finding} />
                        <span className="break-words text-ink-300">{finding.message}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </DetailBlock>
              <DetailBlock label="Secret env keys (names only)">
                {secretKeys.length === 0 ? (
                  <span className="text-ink-400">None declared.</span>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {secretKeys.map((key) => (
                      <Badge key={key} tone="pause" mono title={key}>
                        <span className="max-w-[14rem] truncate">{key}</span>
                      </Badge>
                    ))}
                  </div>
                )}
              </DetailBlock>
            </div>
          </td>
        </tr>
      ) : null}
    </Fragment>
  );
}

function DetailBlock({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-2 text-xs">
      <div className="text-xs uppercase tracking-[0.16em] text-ink-400">{label}</div>
      {children}
    </div>
  );
}
