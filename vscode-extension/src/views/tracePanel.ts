import * as crypto from "node:crypto";
import * as vscode from "vscode";
import type { AgentApi } from "../api";
import { ApiError } from "../api";
import { isBusy } from "../model/trace";
import type { Trace } from "../types";

// Messages the webview may send; anything else is dropped.
type Inbound = { type: "decide"; id: string; approve: boolean } | { type: "brief" } | { type: "refresh" } | { type: "rerun"; rid: string };

export class TracePanel {
  private static readonly open = new Map<string, TracePanel>();
  private readonly panel: vscode.WebviewPanel;
  private trace: Trace | null = null;
  private timer: NodeJS.Timeout | null = null;
  private withBrief = false;

  static rethemeAll(): void {
    for (const p of TracePanel.open.values()) p.panel.webview.html = p.html();
  }

  static async show(ctx: vscode.ExtensionContext, api: AgentApi, target: { rid?: string; session?: string }, pollSeconds: () => number): Promise<void> {
    const key = target.rid ?? `session:${target.session}`;
    const existing = TracePanel.open.get(key);
    if (existing) {
      existing.panel.reveal();
      await existing.load();
      return;
    }
    const panel = new TracePanel(ctx, api, target, pollSeconds);
    TracePanel.open.set(key, panel);
    panel.panel.onDidDispose(() => {
      TracePanel.open.delete(key);
      panel.stopPolling();
    });
    await panel.load();
  }

  private constructor(
    private readonly ctx: vscode.ExtensionContext,
    private readonly api: AgentApi,
    private readonly target: { rid?: string; session?: string },
    private readonly pollSeconds: () => number,
  ) {
    this.panel = vscode.window.createWebviewPanel("titusAgent.trace", target.rid ? `Trace ${target.rid.slice(0, 12)}` : `Trace · ${target.session}`, vscode.ViewColumn.Beside, {
      enableScripts: true,
      localResourceRoots: [vscode.Uri.joinPath(ctx.extensionUri, "dist", "media")],
      retainContextWhenHidden: false,
    });
    this.panel.webview.onDidReceiveMessage((raw: unknown) => void this.onMessage(raw));
    this.panel.webview.html = this.html();
  }

  private async onMessage(raw: unknown): Promise<void> {
    if (!raw || typeof raw !== "object") return;
    const m = raw as Partial<Inbound>;
    if (m.type === "refresh") return this.load();
    if (m.type === "rerun" && typeof m.rid === "string" && /^[0-9a-f]{6,32}$/.test(m.rid)) {
      await vscode.commands.executeCommand("titusAgent.rerunUnderRules", { rid: m.rid });
      return;
    }
    if (m.type === "brief") {
      this.withBrief = true;
      return this.load();
    }
    if (m.type === "decide" && typeof m.id === "string" && typeof m.approve === "boolean" && this.trace?.session) {
      try {
        await this.api.decide(this.trace.session, m.id, m.approve);
        void vscode.window.showInformationMessage(`${m.approve ? "Approved" : "Declined"} ${m.id} on ${this.trace.session}`);
      } catch (err) {
        void vscode.window.showErrorMessage(`Decision failed: ${err instanceof Error ? err.message : String(err)}`);
      }
      return this.load();
    }
  }

  private async load(): Promise<void> {
    try {
      this.trace = this.target.rid ? await this.api.trace(this.target.rid, this.withBrief) : await this.api.sessionTrace(this.target.session as string, this.withBrief);
      void this.panel.webview.postMessage({ type: "trace", trace: this.trace });
      this.panel.title = `Trace ${this.trace.rid.slice(0, 12)}${this.trace.session ? ` · ${this.trace.session}` : ""}`;
      if (isBusy(this.trace.state)) this.startPolling();
      else this.stopPolling();
    } catch (err) {
      const msg = err instanceof ApiError ? `${err.status} ${err.message}` : err instanceof Error ? err.message : String(err);
      void this.panel.webview.postMessage({ type: "error", message: msg });
      this.stopPolling();
    }
  }

  private startPolling(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.load(), this.pollSeconds() * 1000);
  }

  private stopPolling(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  private html(): string {
    const w = this.panel.webview;
    const nonce = crypto.randomBytes(16).toString("base64");
    const script = w.asWebviewUri(vscode.Uri.joinPath(this.ctx.extensionUri, "dist", "media", "trace.js"));
    const style = w.asWebviewUri(vscode.Uri.joinPath(this.ctx.extensionUri, "dist", "media", "titus.css"));
    const theme = String(vscode.workspace.getConfiguration("titusAgent").get("theme", "cyberpunk")) === "vscode" ? "vscode" : "cyberpunk";
    // Fixed markup under a nonce CSP; the only interpolations are the nonce, webview URIs and a
    // two-value theme name.
    // nosemgrep: javascript.lang.security.html-in-template-string.html-in-template-string
    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${w.cspSource}; script-src 'nonce-${nonce}'; img-src ${w.cspSource}; font-src ${w.cspSource};">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="${style}">
<title>Trace</title></head>
<body class="theme-${theme}"><div id="app" aria-live="polite"><div class="error-box" style="border-color:var(--edge);color:var(--dim)">loading trace…</div></div>
<script nonce="${nonce}" src="${script}"></script></body></html>`;
  }
}
