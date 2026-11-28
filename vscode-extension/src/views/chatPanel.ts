import * as crypto from "node:crypto";
import * as vscode from "vscode";
import type { AgentApi } from "../api";
import { ApiError, EventLoop } from "../api";
import { NotSignedIn } from "../auth";
import { append, hasAnswer, type Message } from "../model/transcript";
import type { ApiEvent, ApprovalItem, Session } from "../types";

/** Each session's conversation as this machine saw it, in VS Code's global state (local
 *  disk, not synced): the prompts sent and the answers received, capped. */
export class TranscriptStore {
  constructor(
    private readonly ctx: vscode.ExtensionContext,
    private readonly baseUrl: () => string,
  ) {}
  private key(name: string): string {
    return `titusAgent.transcript:${this.baseUrl()}:${name}`;
  }
  get(name: string): Message[] {
    return this.ctx.globalState.get<Message[]>(this.key(name), []);
  }
  async add(name: string, msg: Message): Promise<Message[]> {
    const next = append(this.get(name), msg);
    await this.ctx.globalState.update(this.key(name), next);
    return next;
  }
  async clear(name: string): Promise<void> {
    await this.ctx.globalState.update(this.key(name), undefined);
  }
}

interface Live {
  rid: string;
  started: string;
  tools: { name: string; args: string; outcome: string; fresh?: boolean }[];
  approvals: (ApprovalItem & { answered?: boolean | null })[];
  resumed: number;
}

// Messages the webview may send; anything else is dropped.
type Inbound =
  | { type: "ready" }
  | { type: "send"; text: string }
  | { type: "decide"; id: string; approve: boolean }
  | { type: "cancel" }
  | { type: "clear" }
  | { type: "openTrace"; rid?: string }
  | { type: "openExternal"; url: string };

export interface ChatDeps {
  ctx: vscode.ExtensionContext;
  api: AgentApi;
  store: TranscriptStore;
  out: vscode.LogOutputChannel;
  theme: () => string;
  pollSeconds: () => number;
  onChanged: () => void;
}

export class ChatPanel {
  private static readonly open = new Map<string, ChatPanel>();
  private readonly panel: vscode.WebviewPanel;
  private loop: EventLoop | null = null;
  private live: Live | null = null;
  private state = "idle";
  private finishing = new Set<string>();

  static isOpen(name: string): boolean {
    return ChatPanel.open.has(name);
  }

  static show(deps: ChatDeps, name: string): ChatPanel {
    const existing = ChatPanel.open.get(name);
    if (existing) {
      existing.panel.reveal();
      return existing;
    }
    const chat = new ChatPanel(deps, name);
    ChatPanel.open.set(name, chat);
    chat.panel.onDidDispose(() => {
      ChatPanel.open.delete(name);
      chat.loop?.stop();
    });
    return chat;
  }

  static rethemeAll(): void {
    for (const c of ChatPanel.open.values()) c.panel.webview.html = c.html();
  }

  private constructor(
    private readonly deps: ChatDeps,
    readonly name: string,
  ) {
    this.panel = vscode.window.createWebviewPanel("titusAgent.chat", `⟁ ${name}`, vscode.ViewColumn.Active, {
      enableScripts: true,
      retainContextWhenHidden: true, // a turn keeps streaming while the tab is in the background
      localResourceRoots: [vscode.Uri.joinPath(deps.ctx.extensionUri, "dist", "media")],
    });
    this.panel.iconPath = vscode.Uri.joinPath(deps.ctx.extensionUri, "media", "activity.svg");
    this.panel.webview.onDidReceiveMessage((raw: unknown) => void this.onMessage(raw));
    this.panel.webview.html = this.html();
  }

  private post(msg: Record<string, unknown>): void {
    void this.panel.webview.postMessage(msg);
  }

  private async onMessage(raw: unknown): Promise<void> {
    if (!raw || typeof raw !== "object") return;
    const m = raw as Partial<Inbound> & Record<string, unknown>;
    try {
      if (m.type === "ready") return await this.sync();
      if (m.type === "send" && typeof m.text === "string" && m.text.trim() && m.text.length <= 20_000) return await this.send(m.text.trim());
      if (m.type === "decide" && typeof m.id === "string" && typeof m.approve === "boolean") return await this.decide(m.id, m.approve);
      if (m.type === "cancel") return await this.cancel();
      if (m.type === "clear") {
        const pick = await vscode.window.showWarningMessage(`Forget the local transcript of "${this.name}"? The session on the server is not touched.`, { modal: true }, "Forget");
        if (pick) {
          await this.deps.store.clear(this.name);
          this.post({ type: "transcript", transcript: [] });
        }
        return;
      }
      if (m.type === "openTrace") {
        const rid = typeof m.rid === "string" && /^[0-9a-f]{6,32}$/.test(m.rid) ? m.rid : undefined;
        await vscode.commands.executeCommand("titusAgent.openTrace", rid ? { rid } : { session: this.name });
        return;
      }
      if (m.type === "openExternal" && typeof m.url === "string" && /^https?:\/\//.test(m.url)) {
        await vscode.env.openExternal(vscode.Uri.parse(m.url));
      }
    } catch (err) {
      this.fail(err);
    }
  }

  private fail(err: unknown): void {
    const msg =
      err instanceof NotSignedIn ? "Not signed in — run “Titus Agent: Sign in”." : err instanceof ApiError ? `${err.status}: ${err.message}` : err instanceof Error ? err.message : String(err);
    this.deps.out.error(`[${this.name}] ${msg}`);
    this.post({ type: "error", message: msg });
  }

  /** The session as the server has it now: replay the turn in flight, import a finished
   *  answer that came from elsewhere, and follow if it is running. */
  private async sync(): Promise<void> {
    let session: Session | null = null;
    try {
      session = await this.deps.api.session(this.name);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 404)) throw err;
    }
    this.state = session?.state ?? "idle";
    let transcript = this.deps.store.get(this.name);
    let after = 0;
    if (session && session.seq > 0) {
      const all = await this.deps.api.events(this.name, 0, 1);
      after = all.seq;
      const turnStart = [...all.events].reverse().find((e) => e.kind === "prompt.accepted");
      if (turnStart && this.busy()) {
        this.live = this.freshLive(String(turnStart["request_id"] ?? session.request_id), turnStart.at);
        for (const e of all.events.filter((e) => e.seq >= turnStart.seq)) this.apply(e, false);
      }
    }
    if (session && !this.busy() && session.request_id && session.text && !hasAnswer(transcript, session.request_id)) {
      transcript = await this.finishTurn(session, false);
    }
    this.post({ type: "init", name: this.name, state: this.state, transcript, live: this.live });
    if (this.busy()) this.follow(after);
  }

  private busy(): boolean {
    return this.state === "running" || this.state === "awaiting_approval";
  }

  private freshLive(rid: string, started: string): Live {
    return { rid, started, tools: [], approvals: [], resumed: 0 };
  }

  private follow(after: number): void {
    this.loop?.stop();
    this.loop = new EventLoop(
      this.deps.api,
      this.name,
      this.deps.pollSeconds,
      (e) => this.apply(e, true),
      (state) => {
        const was = this.state;
        this.state = state;
        if (was !== state) this.deps.onChanged();
      },
      this.deps.out,
    );
    this.loop.start(after);
  }

  /** One event into the live turn; `push` sends the new state to the webview. */
  private apply(e: ApiEvent, push: boolean): void {
    switch (e.kind) {
      case "prompt.accepted":
        this.live = this.freshLive(String(e["request_id"] ?? ""), e.at);
        this.state = "running";
        break;
      case "tool.done":
        this.live ??= this.freshLive("", e.at);
        this.live.tools.push({ name: String(e["tool"] ?? ""), args: String(e["args"] ?? ""), outcome: String(e["outcome"] ?? ""), fresh: push });
        break;
      case "approval.asked": {
        this.live ??= this.freshLive("", e.at);
        const a = e["approval"] as ApprovalItem;
        if (!this.live.approvals.some((x) => x.id === a.id)) this.live.approvals.push({ ...a, answered: null });
        this.state = "awaiting_approval";
        if (push && !this.panel.visible) {
          void vscode.window.showWarningMessage(`${this.name}: ${a.title}`, "Open chat").then((pick) => pick && this.panel.reveal());
        }
        break;
      }
      case "approval.answered":
        for (const a of this.live?.approvals ?? []) if (a.id === e["id"]) a.answered = Boolean(e["approve"]);
        break;
      case "approval.expired":
        for (const a of this.live?.approvals ?? []) if ((e["ids"] as string[] | undefined)?.includes(a.id)) a.answered = false;
        break;
      case "turn.resumed":
        if (this.live) this.live.resumed++;
        this.state = "running";
        break;
      case "turn.finished": {
        this.state = String(e["state"] ?? "done");
        const rid = this.live?.rid;
        this.live = null;
        if (push) {
          this.post({ type: "state", state: this.state });
          void this.deps.api.session(this.name).then(
            (s) => this.finishTurn(s, true, rid),
            (err) => this.fail(err),
          );
        }
        this.deps.onChanged();
        return;
      }
    }
    if (push) this.post({ type: "live", live: this.live });
  }

  /** The finished turn's answer into the transcript, with its tool calls and review from
   *  the trace (latency and verdicts the event stream does not carry). */
  private async finishTurn(s: Session, push: boolean, rid?: string): Promise<Message[]> {
    const id = rid || s.request_id;
    if (this.finishing.has(id)) return this.deps.store.get(this.name);
    this.finishing.add(id);
    let tools: Message["tools"];
    let review: Message["review"] = null;
    try {
      const t = await this.deps.api.sessionTrace(this.name);
      if (t.rid === id) {
        tools = t.tools;
        review = t.review;
      }
    } catch {
      /* the trace is a bonus; the answer stands without it */
    }
    const transcript = await this.deps.store.add(this.name, {
      role: "agent",
      text: s.text,
      at: new Date().toISOString(),
      rid: id,
      state: s.state,
      stopReason: s.stop_reason,
      tools,
      review,
    });
    if (push) this.post({ type: "transcript", transcript });
    return transcript;
  }

  private async send(text: string): Promise<void> {
    if (this.busy()) throw new Error("A turn is already running in this session.");
    const transcript = await this.deps.store.add(this.name, { role: "user", text, at: new Date().toISOString() });
    this.post({ type: "transcript", transcript });
    const r = await this.deps.api.prompt(this.name, text);
    this.state = "running";
    this.live = this.freshLive(r.request_id, new Date().toISOString());
    this.post({ type: "live", live: this.live });
    this.deps.out.info(`[${this.name}] prompt accepted, request ${r.request_id}`);
    this.follow(r.seq);
    this.deps.onChanged();
  }

  private async decide(id: string, approve: boolean): Promise<void> {
    await this.deps.api.decide(this.name, id, approve);
    for (const a of this.live?.approvals ?? []) if (a.id === id) a.answered = approve;
    this.post({ type: "live", live: this.live });
    if (!this.loop) this.follow(0);
  }

  private async cancel(): Promise<void> {
    await this.deps.api.cancel(this.name);
  }

  private html(): string {
    const w = this.panel.webview;
    const nonce = crypto.randomBytes(16).toString("base64");
    const media = (f: string) => w.asWebviewUri(vscode.Uri.joinPath(this.deps.ctx.extensionUri, "dist", "media", f));
    // Fixed markup under a nonce CSP; the only interpolations are the nonce, webview URIs and a
    // two-value theme name. The session name has <>&" removed.
    // nosemgrep: javascript.lang.security.html-in-template-string.html-in-template-string
    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${w.cspSource}; script-src 'nonce-${nonce}'; img-src ${w.cspSource}; font-src ${w.cspSource};">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="${media("titus.css")}">
<title>${this.name.replace(/[<>&"]/g, "")}</title></head>
<body class="theme-${this.deps.theme()}"><div id="app" aria-live="polite"></div>
<script nonce="${nonce}" src="${media("chat.js")}"></script></body></html>`;
  }
}
