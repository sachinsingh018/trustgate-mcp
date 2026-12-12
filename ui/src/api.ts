// Typed client for the TrustGate FastAPI control tower (mirrors openapi.yaml).
// No mocks: every call hits the live backend. Admin token lives in sessionStorage only.

export type Severity = "low" | "medium" | "high" | "critical";
export type Decision = "allow" | "block" | "pause_for_review";
export type EvilMode =
  | "clean"
  | "rug_pull"
  | "prompt_injection"
  | "canary_exfil"
  | "shadow_tool"
  | "ssrf_metadata";
export const EVIL_MODES: readonly EvilMode[] = [
  "clean",
  "rug_pull",
  "prompt_injection",
  "canary_exfil",
  "shadow_tool",
  "ssrf_metadata",
];
export type QueueStatus = "pending" | "approved" | "rejected";

export interface HealthResponse {
  status: string;
  sandbox_backend: string;
  kev_loaded: boolean;
  kev_count?: number | null;
  version: string;
}

export interface ThreatFinding {
  rule_id: string;
  severity: Severity;
  source: string;
  message: string;
}

export interface ResolveRequest {
  need: string;
  limit?: number;
  require_live?: boolean;
  risk_budget?: number;
  require_claim_verified?: boolean;
}

export interface CandidateServer {
  id: string;
  handle: string;
  name: string;
  status: string;
  endpoint_url?: string | null;
  trust_score: number;
  blocked?: boolean;
  routing_probability?: number | null;
  active_mu?: number | null;
  predicted_cost?: number | null;
  risk_budget?: number | null;
  findings: ThreatFinding[];
}

export interface ResolveResponse {
  query: string;
  candidates: CandidateServer[];
  cached_snapshot?: boolean;
}

export interface ExecuteRequest {
  server_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  session_id?: string;
  inject_secret_name?: string | null;
}

export interface StageTimingsMs {
  wellknown_ms: number;
  owasp_rules_ms: number;
  squarecb_ms: number;
  sandbox_ms: number;
  receipt_sign_ms: number;
  total_ms: number;
  /** Tier 2 semantic LLM checker wall time; null or absent when it did not run. */
  llm_checker_ms?: number | null;
}

export type AgentScenario = "clean_sec_lookup" | "evil_rug_pull";
export type AgentMode = "live" | "offline_replay";
export type AgentToolName = "resolve_safe_tool" | "execute_sandboxed_tool" | "verify_receipt";
export type AgentStopReason = "completed" | "step_cap" | "time_cap" | "llm_error";

export interface AgentRunRequest {
  scenario: AgentScenario;
  prompt?: string | null;
  require_live?: boolean;
  session_id?: string;
}

export interface AgentToolCall {
  step: number;
  tool: AgentToolName;
  arguments: Record<string, unknown>;
  decision?: Decision | null;
  agent_guidance?: string | null;
  receipt_id?: string | null;
  rule_ids?: string[];
  summary: string;
  duration_ms: number;
}

export interface AgentRunResponse {
  mode: AgentMode;
  model?: string | null;
  scenario: AgentScenario;
  prompt: string;
  tool_calls: AgentToolCall[];
  final_decision?: Decision | null;
  explanation: string;
  steps_used: number;
  elapsed_ms: number;
  stopped_reason: AgentStopReason;
}

export type OriginCheckStatus = "allowed" | "refused" | "not_requested";

/** What the tool could see of host-proxy credentials; never a raw secret or canary. */
export interface VaultTrace {
  tool_visible_handle: string;
  origin_check_status: OriginCheckStatus;
  target_origin?: string | null;
  canary_bytes_leaked?: number;
}

export interface ExecuteResponse {
  decision: Decision;
  case_id?: string | null;
  receipt_id?: string | null;
  sandbox_backend: string;
  output?: Record<string, unknown> | unknown[] | string | null;
  findings: ThreatFinding[];
  audit_hash: string;
  agent_guidance?: string | null;
  stage_timings_ms?: StageTimingsMs | null;
  vault_trace?: VaultTrace | null;
}

export type PolicyKind = "human_block" | "kill_switch";

export interface LearnedPolicy {
  policy_id: string;
  kind: PolicyKind;
  server_id: string;
  tool_name?: string | null;
  rule_ids?: string[];
  source_case_id?: string | null;
  reviewer: string;
  reason: string;
  receipt_id: string;
  created_at: string;
  active?: boolean;
}

export interface KillSwitchRequest {
  server_id: string;
  reason: string;
}

export interface KillSwitchResponse {
  server_id: string;
  policy_id: string;
  receipt_id: string;
  audit_hash: string;
  revoked_grants: number;
  created_at: string;
}

export type TrustGrade = "A" | "B" | "C" | "D" | "F";

export interface ServerAudit {
  name: string;
  transport: "stdio" | "http" | "sse" | "unknown";
  command?: string | null;
  package?: string | null;
  package_version?: string | null;
  pinned?: boolean;
  url_origin?: string | null;
  wellknown_id?: string | null;
  wellknown_status: "verified" | "unclaimed" | "not_found" | "degraded";
  intel_status: "clear" | "findings" | "degraded" | "skipped";
  grade: TrustGrade;
  score: number;
  reasons?: string[];
  findings?: ThreatFinding[];
  secret_env_keys?: string[];
}

export interface AuditConfigResponse {
  format: "claude_desktop" | "cursor" | "omp" | "unknown";
  server_count: number;
  overall_grade: TrustGrade;
  degraded: boolean;
  servers: ServerAudit[];
  wrapped_config: Record<string, unknown>;
}

export interface DirectionLogEntry {
  index: number;
  timestamp: string;
  decision: string;
  why: string;
  outcome: string;
}

export interface DirectionLogResponse {
  title: string;
  entries: DirectionLogEntry[];
}

export interface QueueCase {
  case_id: string;
  server_id: string;
  tool_name: string;
  status: QueueStatus;
  reason: string;
  findings: ThreatFinding[];
  created_at: string;
  decided_at?: string | null;
  reviewer_note?: string | null;
}

export interface QueueDecisionRequest {
  action: "approve" | "reject";
  append_to_golden?: boolean;
  note?: string;
}

export interface EvilMcpModeState {
  mode: EvilMode;
}

export interface ReceiptRecord {
  receipt_id: string;
  input_hash: string;
  output_hash: string;
  outcome: string;
  signature_b64: string;
  public_key_b64: string;
  wellknown_receipt_id?: string | null;
  rekor_verified?: boolean;
  created_at: string;
}

export interface ReceiptVerifyResponse {
  receipt_id: string;
  signature_valid: boolean;
  rekor_verified: boolean;
  details?: string | null;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  event_type: string;
  payload_json: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  total_entries: number;
  broken_seq: number | null;
}

export interface EvalReport {
  run_id: string;
  total_cases: number;
  benign_count: number;
  adversarial_count: number;
  policy_f1: number;
  benign_precision: number;
  adversarial_recall: number;
  false_clearance_rate: number;
  passed_invariant: boolean;
  failing_case_ids?: string[];
}

export interface EvalHistorySnapshot {
  round: number;
  phase: "before" | "after";
  total_cases: number;
  policy_f1: number;
  benign_precision: number;
  adversarial_recall: number;
  false_clearance_rate: number;
  bypasses_caught: number;
  bypasses_total: number;
  new_rules_added: number;
  failing_case_ids?: string[];
}

export interface EvalHistoryResponse {
  version: string;
  snapshots: EvalHistorySnapshot[];
}

export interface AblationPolicySeries {
  name: string;
  cumulative_overshoot: number[];
  mean_latency_ms: number[];
  violation_ratio: number;
  final_overshoot: number;
  realized_cumulative_overshoot: number[];
  realized_final_overshoot: number;
  mean_loss: number;
}

export interface AblationResponse {
  rounds: number;
  seed: number;
  risk_budget: number;
  n_arms: number;
  policies: AblationPolicySeries[];
  mu_trajectory: number[];
  conservative_safe_mean_loss: number;
  reduction_vs_primal_dual: number;
  reduction_vs_static: number;
  realized_reduction_vs_primal_dual: number;
  realized_reduction_vs_static: number;
}

export type RaceMode = "canary_exfil" | "rug_pull";
export type TaintLabel = "PRIVATE_SECRET" | "UNTRUSTED_INPUT" | "OUTBOUND_SINK";

export interface RaceTrack {
  track: "unprotected" | "trustgate";
  status: "compromised" | "protected";
  decision?: Decision | null;
  elapsed_ms: number;
  leaked_secrets_count: number;
  leaked_bytes?: number;
  exfil_target?: string | null;
  rules_fired?: string[];
  receipt_id?: string | null;
  receipt_verified?: boolean;
  case_id?: string | null;
  /** Unprotected track only; contains only the synthetic AKIA_DEMO_CANARY_NOT_REAL credential. */
  raw_output?: unknown;
  agent_summary: string;
}

export interface RaceResponse {
  mode: RaceMode;
  task: string;
  server_id: string;
  tool_name: string;
  session_id: string;
  unprotected: RaceTrack;
  trustgate: RaceTrack;
  explanation: string;
  explanation_mode: "live" | "offline";
  model?: string | null;
  elapsed_ms: number;
}

export interface KillChainNode {
  step: number;
  server_id: string;
  tool_name: string;
  taint_label: TaintLabel;
  decision: Decision;
  session_taints?: TaintLabel[];
  rule_ids?: string[];
  receipt_id?: string | null;
  case_id?: string | null;
  elapsed_ms: number;
}

export interface TaintDemoResponse {
  session_id: string;
  kill_chain: KillChainNode[];
  final_decision: Decision;
  blocked_rule?: string | null;
  receipt_id?: string | null;
  receipt_signature_valid?: boolean;
  receipt?: ReceiptRecord | null;
  summary: string;
  elapsed_ms: number;
}

/** Non-2xx response. `status` is the HTTP code (0 for network failure). */
export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(status === 0 ? `network error: ${detail}` : `HTTP ${status}: ${detail}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

/** Same origin in production (served by FastAPI); direct to uvicorn under `vite dev`. */
export const API_BASE: string =
  import.meta.env.VITE_API_BASE ?? (import.meta.env.DEV ? "http://127.0.0.1:8000" : "");

interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  token?: string;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const token = opts.token?.trim();
  if (token) headers.Authorization = `Bearer ${token}`;
  // Bound both the response and its body. Multi-call demos can take several VM boots.
  const timeout = AbortSignal.timeout(opts.method === "POST" ? 90_000 : 15_000);
  const signal = opts.signal ? AbortSignal.any([opts.signal, timeout]) : timeout;
  try {
    const res = await fetch(`${API_BASE}${path}`, {
      method: opts.method ?? "GET",
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal,
    });
    if (!res.ok) {
      // Never retain or display error bodies (which may include user inputs).
      throw new ApiError(res.status, path);
    }
    const data: unknown = await res.json();
    if (!data || typeof data !== "object" || Array.isArray(data) || "detail" in data || !Object.keys(data).length) {
      throw new ApiError(502, path);
    }
    return data as T;
  } catch (err) {
    if (err instanceof ApiError || opts.signal?.aborted) throw err;
    if (timeout.aborted) throw new ApiError(408, path);
    throw new ApiError(err instanceof SyntaxError ? 502 : 0, path);
  }
}

export const api = {
  health: (signal?: AbortSignal) => request<HealthResponse>("/health", { signal }),
  resolve: (body: ResolveRequest, signal?: AbortSignal) =>
    request<ResolveResponse>("/api/v1/resolve", { method: "POST", body, signal }),
  execute: (body: ExecuteRequest) =>
    request<ExecuteResponse>("/api/v1/execute", { method: "POST", body }),
  listQueue: (status: QueueStatus | "all" = "pending", signal?: AbortSignal) =>
    request<{ cases: QueueCase[] }>(`/api/v1/queue?status=${status}`, { signal }),
  decide: (caseId: string, body: QueueDecisionRequest, token: string) =>
    request<QueueCase>(`/api/v1/queue/${encodeURIComponent(caseId)}/decision`, {
      method: "POST",
      body,
      token,
    }),
  getMode: (signal?: AbortSignal) => request<EvilMcpModeState>("/api/v1/evil-mcp/mode", { signal }),
  /** Public: borrows `mode` for this one call only, so judges need no admin token and never race each other. */
  runScenario: (mode: EvilMode, sessionId: string, signal?: AbortSignal) =>
    request<ExecuteResponse>("/api/v1/evil-mcp/scenario", {
      signal,
      method: "POST",
      body: { mode, session_id: sessionId },
    }),
  setMode: (mode: EvilMode, token: string) =>
    request<EvilMcpModeState>("/api/v1/evil-mcp/mode", { method: "POST", body: { mode }, token }),
  getReceipt: (receiptId: string) =>
    request<ReceiptRecord>(`/api/v1/receipts/${encodeURIComponent(receiptId)}`),
  verifyReceipt: async (receiptId: string) => {
    const path = "/api/v1/receipts/verify";
    const result = await request<ReceiptVerifyResponse>(path, { method: "POST", body: { receipt_id: receiptId } });
    // A truthy string such as "false" is not evidence, nor is verification of another receipt.
    if (result.receipt_id !== receiptId || typeof result.signature_valid !== "boolean" ||
        typeof result.rekor_verified !== "boolean") throw new ApiError(502, path);
    return result;
  },
  audit: (limit = 100, signal?: AbortSignal) =>
    request<{ entries: AuditEntry[] }>(`/api/v1/audit?limit=${limit}`, { signal }),
  verifyAudit: async () => {
    const path = "/api/v1/audit/verify";
    const result = await request<AuditVerifyResponse>(path);
    if (typeof result.valid !== "boolean") throw new ApiError(502, path);
    return result;
  },
  runEvals: (token: string) => request<EvalReport>("/api/v1/evals/run", { method: "POST", body: {}, token }),
  latestEval: (signal?: AbortSignal) => request<EvalReport>("/api/v1/evals/latest", { signal }),
  evalHistory: (signal?: AbortSignal) => request<EvalHistoryResponse>("/api/v1/evals/history", { signal }),
  ablation: (signal?: AbortSignal) => request<AblationResponse>("/api/v1/optimizer/ablation", { signal }),
  policies: (signal?: AbortSignal) => request<{ policies: LearnedPolicy[] }>("/api/v1/policies", { signal }),
  killSwitch: (body: KillSwitchRequest, token: string) =>
    request<KillSwitchResponse>("/api/v1/kill-switch", { method: "POST", body, token }),
  auditConfig: (configText: string) =>
    request<AuditConfigResponse>("/api/v1/audit-config", {
      method: "POST",
      body: { config_text: configText },
    }),
  directionLog: (signal?: AbortSignal) => request<DirectionLogResponse>("/api/v1/direction-log", { signal }),
  runAgent: (body: AgentRunRequest, signal?: AbortSignal) =>
    request<AgentRunResponse>("/api/v1/agent/run", { method: "POST", body, signal }),
  /** Public: unprotected raw MCP vs TrustGate on the same EvilMCP call. */
  runRace: async (mode: RaceMode, signal?: AbortSignal) => {
    const path = "/api/v1/race";
    const result = await request<RaceResponse>(path, { method: "POST", body: { mode }, signal });
    for (const track of [result.trustgate, result.unprotected]) {
      if (!track || (track.receipt_verified !== undefined && typeof track.receipt_verified !== "boolean")) {
        throw new ApiError(502, path);
      }
    }
    return result;
  },
  /** Public: 3-step Lethal Trifecta chain in a fresh isolated session. */
  runTaintDemo: async (signal?: AbortSignal) => {
    const path = "/api/v1/taint/demo";
    const result = await request<TaintDemoResponse>(path, { method: "POST", signal });
    if (result.receipt_signature_valid !== undefined && typeof result.receipt_signature_valid !== "boolean") {
      throw new ApiError(502, path);
    }
    return result;
  },
};

const TOKEN_KEY = "trustgate.adminToken";

/** Dev builds may prefill from VITE_DEMO_ADMIN_TOKEN; production bundles always start blank. */
export function initialAdminToken(): string {
  const stored = sessionStorage.getItem(TOKEN_KEY);
  if (stored !== null) return stored;
  if (import.meta.env.DEV) return import.meta.env.VITE_DEMO_ADMIN_TOKEN ?? "";
  return "";
}

export function storeAdminToken(token: string): void {
  if (token) sessionStorage.setItem(TOKEN_KEY, token);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export function errorMessage(err: unknown): string {
  if (!(err instanceof ApiError)) return "TrustGate could not finish this request. Please try again.";
  switch (err.status) {
    case 0: return "Connection lost. Check your network and try again.";
    case 401:
    case 403: return "Access denied. Check your token under Admin Auth before retrying.";
    case 404: return "This record is unavailable. Refresh the list or try again.";
    case 409: return "This record changed. Refresh it before taking another action.";
    case 413: return "This request is too large. Reduce the input and try again.";
    case 400:
    case 422: return "TrustGate could not accept this input. Check the values and try again.";
    case 429: return "Too many requests. Wait a few seconds before retrying.";
    case 408:
    case 504: return "The request timed out. Check the audit ledger before repeating an action.";
    case 502: return "The service returned an incomplete response. Try again shortly.";
    case 503:
      if (err.detail === "/api/v1/resolve") return "Wellknown is not responding. Live discovery is temporarily unavailable.";
      if (err.detail === "/api/v1/agent/run") return "The live agent is temporarily unavailable. Try again shortly.";
      return "A required service is temporarily unavailable. Try again shortly.";
    default: return "The service could not finish this request. Please try again.";
  }
}

/** Session ids must match ^[A-Za-z0-9._-]{1,64}$ and stay under the per-session call budget. */
export function freshSessionId(prefix = "ui"): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}
