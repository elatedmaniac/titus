import * as vscode from "vscode";
import { AccessAuth, NotSignedIn } from "./auth";
import { requireBaseUrl } from "./baseUrl";
import type { LogFilter } from "./model/logQuery";
import { toParams } from "./model/logQuery";
import type {
  ApiEvent,
  CheckRequest,
  CheckResponse,
  EvalRequest,
  EvalResponse,
  EventsResponse,
  FactSource,
  FactsResponse,
  Identity,
  KeysResponse,
  LogsResponse,
  ProposeRequest,
  ProposeResponse,
  RulesPrograms,
  ScoreRequest,
  ScoreResponse,
  Session,
  SessionState,
  SendResponse,
  SourceCheckResponse,
  SourceProjectRequest,
  SourceSendRequest,
  ProjectResponse,
  RegisterResponse,
  Trace,
  TraceSummary,
} from "./types";

// Cloudflare's bot rules challenge generic HTTP-library agents (`node`, `undici`) with an
// HTML page before Access sees the request; a descriptive client name passes to Access,
// which still requires the token. Honest, not a browser imitation.
export const USER_AGENT = "titus-agent-vscode/0.2.0 (VS Code)";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly body: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

export class AgentApi {
  constructor(
    private readonly auth: AccessAuth,
    private readonly baseUrl: () => string,
    private readonly out: vscode.LogOutputChannel,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  private async request<T>(method: string, path: string, init: { body?: unknown; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<T> {
    const url = requireBaseUrl(this.baseUrl()) + path;
    let retried = false;
    for (;;) {
      const token = await this.auth.getToken();
      const headers: Record<string, string> = { authorization: `Bearer ${token}`, accept: "application/json", "user-agent": USER_AGENT, "x-requested-with": "titus-agent-vscode" };
      if (init.body !== undefined) headers["content-type"] = "application/json";
      const signals = [AbortSignal.timeout(init.timeoutMs ?? 30_000)];
      if (init.signal) signals.push(init.signal);
      const r = await this.fetchImpl(url, {
        method,
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        signal: AbortSignal.any(signals),
      });
      if (r.status === 401 && !retried) {
        retried = true;
        await this.auth.invalidate();
        continue; // getToken() now throws NotSignedIn, or a refresh produced a new token
      }
      const text = await r.text();
      let data: Record<string, unknown> = {};
      try {
        data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
      } catch {
        data = { error: text.slice(0, 200) };
      }
      if (!r.ok) {
        this.out.debug(`${method} ${path} → ${r.status} ${String(data["error"] ?? "")}`);
        throw new ApiError(r.status, String(data["error"] ?? `HTTP ${r.status}`), data);
      }
      return data as T;
    }
  }

  identity(): Promise<Identity> {
    return this.request("GET", "/api/identity");
  }
  keys(): Promise<KeysResponse> {
    return this.request("GET", "/api/keys");
  }
  /** The value travels once, to the bot, which seals it in the control plane; nothing is kept here. */
  setKey(name: string, value: string): Promise<{ name: string; verified: boolean }> {
    return this.request("POST", "/api/keys", { body: { name, value } });
  }
  clearKey(name: string): Promise<{ removed: number }> {
    return this.request("DELETE", `/api/keys/${encodeURIComponent(name)}`);
  }
  sessions(): Promise<Session[]> {
    return this.request("GET", "/api/sessions");
  }
  session(name: string): Promise<Session> {
    return this.request("GET", `/api/sessions/${encodeURIComponent(name)}`);
  }
  prompt(name: string, prompt: string): Promise<{ request_id: string; state: SessionState; seq: number }> {
    return this.request("POST", `/api/sessions/${encodeURIComponent(name)}/prompts`, { body: { prompt } });
  }
  events(name: string, after: number, wait: number, signal?: AbortSignal): Promise<EventsResponse> {
    const q = new URLSearchParams({ after: String(after), wait: String(wait) });
    return this.request("GET", `/api/sessions/${encodeURIComponent(name)}/events?${q}`, { timeoutMs: (wait + 10) * 1000, signal });
  }
  decide(name: string, approvalId: string, approve: boolean): Promise<Session> {
    return this.request("POST", `/api/sessions/${encodeURIComponent(name)}/approvals/${encodeURIComponent(approvalId)}`, { body: { approve } });
  }
  cancel(name: string): Promise<Session> {
    return this.request("DELETE", `/api/sessions/${encodeURIComponent(name)}`);
  }
  logs(filter: LogFilter, signal?: AbortSignal): Promise<LogsResponse> {
    return this.request("GET", `/api/logs?${toParams(filter)}`, { signal });
  }
  traces(limit = 50): Promise<{ traces: TraceSummary[] }> {
    return this.request("GET", `/api/traces?limit=${limit}`);
  }
  trace(rid: string, brief = false, source: "auto" | "memory" | "logs" = "auto"): Promise<Trace> {
    return this.request("GET", `/api/traces/${encodeURIComponent(rid)}?brief=${brief ? 1 : 0}&source=${source}`);
  }
  sessionTrace(name: string, brief = false): Promise<Trace> {
    return this.request("GET", `/api/sessions/${encodeURIComponent(name)}/trace?brief=${brief ? 1 : 0}`);
  }

  // The rules workbench (docs/rules-api.md). Evaluation runs under a 45 s budget on the
  // bot; 55 s here stays inside nginx's 60 s read timeout and still sees the bot's 504.
  rulesPrograms(): Promise<RulesPrograms> {
    return this.request("GET", "/api/rules/programs");
  }
  rulesCheck(req: CheckRequest): Promise<CheckResponse> {
    return this.request("POST", "/api/rules/check", { body: req });
  }
  rulesFacts(source: FactSource, limit = 200): Promise<FactsResponse> {
    const q = new URLSearchParams({ limit: String(limit) });
    for (const [k, v] of Object.entries(source)) if (v !== undefined && v !== "") q.set(k, String(v));
    return this.request("GET", `/api/rules/facts?${q}`);
  }
  rulesEval(req: EvalRequest): Promise<EvalResponse> {
    return this.request("POST", "/api/rules/eval", { body: req, timeoutMs: 55_000 });
  }
  rulesScore(req: ScoreRequest): Promise<ScoreResponse> {
    return this.request("POST", "/api/rules/score", { body: req, timeoutMs: 55_000 });
  }
  rulesPropose(req: ProposeRequest): Promise<ProposeResponse> {
    return this.request("POST", "/api/rules/propose", { body: req });
  }
  sourceCheck(specYaml: string): Promise<SourceCheckResponse> {
    return this.request("POST", "/api/rules/source/check", { body: { spec_yaml: specYaml } });
  }
  sourceSend(req: SourceSendRequest): Promise<SendResponse> {
    return this.request("POST", "/api/rules/source/send", { body: req, timeoutMs: 55_000 });
  }
  sourceProject(req: SourceProjectRequest): Promise<ProjectResponse> {
    return this.request("POST", "/api/rules/source/project", { body: req });
  }
  sourceRegister(specYaml: string): Promise<RegisterResponse> {
    return this.request("POST", "/api/rules/source/register", { body: { spec_yaml: specYaml } });
  }
  sourceUnregister(id: string): Promise<{ id: string; status: "removed" }> {
    return this.request("DELETE", `/api/rules/source/register/${encodeURIComponent(id)}`);
  }
}

/** Follows one session's events by long-polling until the turn finishes or stop(). */
export class EventLoop {
  private controller = new AbortController();
  private stopped = false;

  constructor(
    private readonly api: AgentApi,
    readonly name: string,
    private readonly wait: () => number,
    private readonly onEvent: (event: ApiEvent) => void,
    private readonly onState: (state: SessionState) => void,
    private readonly out: vscode.LogOutputChannel,
  ) {}

  start(after = 0): void {
    void this.run(after);
  }

  stop(): void {
    this.stopped = true;
    this.controller.abort();
  }

  private async run(after: number): Promise<void> {
    let backoff = 1000;
    while (!this.stopped) {
      try {
        const r = await this.api.events(this.name, after, this.wait(), this.controller.signal);
        backoff = 1000;
        for (const e of r.events) {
          after = Math.max(after, e.seq);
          this.onEvent(e);
        }
        this.onState(r.state);
        if (r.state === "done" || r.state === "error" || r.state === "cancelled" || r.state === "idle") return;
      } catch (err) {
        if (this.stopped) return;
        if (err instanceof NotSignedIn) {
          this.out.warn(`stopped following ${this.name}: not signed in`);
          return;
        }
        const status = err instanceof ApiError ? err.status : 0;
        if (status === 404) return;
        const retryAfter = err instanceof ApiError ? Number(err.body["retry_after"] ?? 0) : 0;
        this.out.debug(`events ${this.name}: ${String(err)}; retry in ${backoff} ms`);
        await new Promise((res) => setTimeout(res, retryAfter ? retryAfter * 1000 : backoff));
        backoff = Math.min(backoff * 2, 30_000);
      }
    }
  }
}
