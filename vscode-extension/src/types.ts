// The session API's shapes (discord-bot/app/session_api.py OPENAPI). Kept by hand and
// checked against a recorded openapi.json by scripts/smoke.mjs.

export type SessionState = "idle" | "running" | "awaiting_approval" | "done" | "error" | "cancelled";

export interface ApprovalItem {
  id: string;
  title: string;
  detail: string;
  lang: string | null;
  kind: string | null;
  record: string | null;
}

export interface Session {
  name: string;
  thread: string;
  state: SessionState;
  request_id: string;
  stop_reason: string | null;
  text: string;
  approvals: ApprovalItem[];
  seq: number;
}

export interface ApiEvent {
  seq: number;
  at: string;
  kind:
    | "prompt.accepted"
    | "tool.done"
    | "approval.asked"
    | "approval.answered"
    | "approval.expired"
    | "turn.resumed"
    | "turn.finished";
  [key: string]: unknown;
}

export interface EventsResponse {
  events: ApiEvent[];
  seq: number;
  state: SessionState;
}

export interface Identity {
  email: string;
  execution_enabled: boolean;
}

export interface LogLine {
  ts: string | null;
  at: string;
  level: string;
  logger: string;
  kind: string;
  message: string;
  rid: string | null;
  fields: Record<string, string>;
}

export interface LogsResponse {
  query: Record<string, unknown>;
  lines: LogLine[];
  truncated: boolean;
}

export interface ToolCall {
  seq: number;
  name: string;
  args: string;
  outcome: string;
  ms: number;
  finished: string | null;
}

export interface TraceApproval {
  id: string | null;
  title: string;
  detail: string;
  kind: string | null;
  record: string | null;
  asked: string | null;
  answer: boolean | null;
  answered: string | null;
  source: string | null;
}

export interface Verdict {
  claim: string;
  sentence: string;
  predicate: string;
  verdict: string;
  rule: string;
  derived_by: string[];
  sources: string[];
  because: string;
}

export interface Review {
  claims?: number;
  proved?: number;
  contradicted?: number;
  unsupported?: number;
  stale?: number;
  mistranslated?: number;
  failed?: { sentence: string; verdict: string; because: string }[];
  timed_out?: boolean;
  feedback?: boolean;
  revised?: boolean;
}

export interface Trace {
  rid: string;
  origin: "api" | "mcp" | "discord";
  session: string | null;
  email: string;
  thread: string;
  started: string;
  finished: string | null;
  state: SessionState;
  stop_reason: string | null;
  tools: ToolCall[];
  approvals: TraceApproval[];
  review: Review | null;
  verdicts: Verdict[];
  facts_count: number;
  brief?: string | null;
  source: "memory" | "logs";
  history?: string[];
}

export interface TraceSummary extends Omit<Trace, "tools" | "approvals" | "verdicts"> {
  tool_count: number;
  approval_count: number;
}

// The rules workbench (/api/rules/*). Contract: docs/rules-api.md.

export type RuleProgram = "research" | "operational" | "verdicts" | "loop" | "next" | "runbooks";
export const RULE_PROGRAMS: readonly RuleProgram[] = ["research", "operational", "verdicts", "loop", "next", "runbooks"];
/** The embedded file behind each program, under discord-bot/reasoner/. */
export const PROGRAM_FILES: Record<RuleProgram, string> = {
  research: "rules.mg",
  operational: "operational.mg",
  verdicts: "verdicts.mg",
  loop: "loop.mg",
  next: "next.mg",
  runbooks: "runbooks.mg",
};

export type FactArg = string | number | boolean;
/** [pred, args, src]: the shape shared by loop facts, goal facts and the claims corpus. */
export type FactTriple = [string, FactArg[], string];
/** [pred, args]: a fact without its source. */
export type FactPair = [string, FactArg[]];

export interface RuleInfo {
  name: string;
  head: string;
  body: string[];
  line: number;
  origin: "core" | "override" | "request" | "approved";
}

export interface ProgramInfo {
  name: RuleProgram;
  file: string;
  source: string;
  declared: Record<string, number>;
  rules: RuleInfo[];
}

export interface RulesPrograms {
  programs: ProgramInfo[];
  vocabulary: Record<string, { args: string[]; meaning: string; cues: string; single: number | null }>;
  arg_kind: Record<string, string>;
  approved_rules: string;
}

export interface Diagnostic {
  severity: "error" | "warning" | "info";
  line: number;
  col: number;
  message: string;
  source: "lint" | "engine";
}

export interface CheckRequest {
  program: RuleProgram;
  program_text?: string;
  rules?: string;
  decls?: Record<string, number>;
  target?: "rules" | "program";
}

export interface CheckResponse {
  ok: boolean;
  diagnostics: Diagnostic[];
  rules: RuleInfo[];
  override: boolean;
}

export type FactSource =
  | { ticket: string }
  | { thread: string }
  | { rid: string }
  | { corpus: "claims" | "research-graph" | "joern" | "congress"; subject?: string; sample?: number };

export interface FactsResponse {
  facts: FactTriple[];
  decls: Record<string, number>;
  count: number;
  truncated: boolean;
  quarantined: Record<string, number>;
  ref: { kind: string; value: string };
}

export interface DerivedFact {
  p: string;
  a: FactArg[];
  rule: string;
  origin: RuleInfo["origin"];
  premises: FactTriple[];
  absent?: FactPair[];
}

export interface Diff {
  added: FactPair[];
  removed: FactPair[];
  by_rule: Record<string, { added: number; removed: number }>;
}

export interface EvalRequest {
  program: RuleProgram;
  program_text?: string;
  rules?: string;
  decls?: Record<string, number>;
  facts?: FactTriple[];
  source?: FactSource;
  baseline?: boolean;
}

export interface EvalResponse {
  derived: DerivedFact[];
  truncated: boolean;
  diff: Diff | null;
  baseline: { count: number } | null;
  timing: { candidate_ms: number; baseline_ms: number | null; baseline_skipped: boolean };
  rules_fired: Record<string, number>;
  facts_used: number;
  override: boolean;
}

export interface ScoreRequest {
  program: RuleProgram;
  program_text?: string;
  rules?: string;
  corpus: "claims";
  split: "dev";
  limit?: number;
}

export type Confusion = Record<string, Record<string, number>>;

export interface ScoreResponse {
  n: number;
  confusion: { baseline: Confusion; candidate: Confusion };
  changed: { subject: string; text: string; claim: { predicate: string; args: FactArg[] }; truth: string; before: string; after: string }[];
}

export interface ProposeRequest {
  name: string;
  rule: string;
  meaning: string;
  args: string[];
  kinds: Record<string, string>;
  single?: string | null;
}

export interface ProposeResponse {
  id: string;
  name: string;
  head: string;
  clause: string;
  status: string;
  hits: number;
}

/** A rule test written to discord-bot/reasoner/testdata/<name>.json (Go TestFixtures). */
export interface RuleFixture {
  program: RuleProgram;
  facts: FactTriple[];
  rules?: string;
  program_text?: string;
  expect: FactPair[];
  forbid: FactPair[];
  claims?: { text: string; claim: { predicate: string; args: FactArg[] }; verdict: string }[];
}

// The source workbench (/api/rules/source/*): a draft sources/*.yaml spec, sent through the
// bot's own fetch path, its rows projected to facts. Contract: docs/rules-api.md.

export interface ParamInfo {
  type: "string" | "integer" | "number" | "boolean";
  description?: string;
  required?: boolean;
  default?: string | number | boolean | null;
  enum?: string[] | null;
  pattern?: string | null;
  in?: "query" | "path";
}

export interface SourceFactSpec {
  meaning?: string;
  cues?: string;
  args: Record<string, string>;
  kinds?: Record<string, string>;
  single?: string | null;
  optional?: string[];
  prefix?: Record<string, string>;
  as_of?: string;
}

export interface OperationInfo {
  description: string;
  path: string;
  params: Record<string, ParamInfo>;
  fixed?: Record<string, string>;
  response?: { format: "json" | "csv"; records: string; single: boolean };
  columns?: string[];
  facts?: Record<string, SourceFactSpec>;
}

export interface SourceSpecInfo {
  id: string;
  title: string;
  base_url: string;
  hosts: string[];
  auth: { kind: "none" | "header" | "query" | "bearer"; name: string; secret: string; optional: boolean };
  operations: Record<string, OperationInfo>;
}

export interface SourceDiagnostic extends Diagnostic {
  /** The pydantic field path ("operations.search.params.q.type"), "" when not a field. */
  path: string;
}

export interface SourceCheckResponse {
  ok: boolean;
  diagnostics: SourceDiagnostic[];
  spec: SourceSpecInfo | null;
  describe: string;
  /** auth.secret: the env var the bot reads the token from, and whether it is set there. */
  secret: { name: string; set: boolean } | null;
}

export interface Dropped {
  row: number;
  pred: string;
  reason: string;
  /** The column the drop is about (missing column, kind refusal), when there is one. */
  column: string | null;
}

export interface ProjectResponse {
  columns: string[];
  rows: Record<string, unknown>[];
  rows_seen: number;
  facts: FactTriple[];
  dropped: Dropped[];
  decls: Record<string, number>;
  warnings: string[];
}

export interface SendResponse extends ProjectResponse {
  shown_url: string;
  status: number;
  elapsed_ms: number;
  raw: { text: string; truncated: boolean; content_type: string };
}

export interface SourceSendRequest {
  spec_yaml: string;
  operation: string;
  params: Record<string, string | number | boolean>;
}

export interface SourceProjectRequest {
  operation_yaml: string;
  text: string;
  format?: "json" | "csv";
}

/** One saved request in the Source tab's collection (workspaceState). */
export interface SavedRequest {
  name: string;
  spec_yaml: string;
  operation: string;
  params: Record<string, string | number | boolean>;
  saved: string;
}

/** POST /api/rules/source/register: the spec is live in the running bot (not yet baked into the image). */
export interface RegisterResponse {
  id: string;
  status: "live" | "replaced";
  durable: boolean;
  note: string;
  tools: string[];
  domain: string;
  facts: string[];
}

/** GET /api/keys (docs/keys-api.md): a person's own third-party API keys, names only. */
export interface StoredKey {
  name: string;
  created_ns: number;
  verified_ns: number | null;
}
export interface KeyProvider {
  name: string;
  label: string;
  where: string;
  metered: boolean;
  operator_fallback: boolean;
}
export interface KeysResponse {
  keys: StoredKey[];
  providers: KeyProvider[];
}
