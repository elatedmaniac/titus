import * as vscode from "vscode";
import type { AgentApi } from "../api";
import { NotSignedIn } from "../auth";
import { isBusy } from "../model/trace";
import type { ApprovalItem, Session } from "../types";

export type SessionNode =
  | { kind: "session"; session: Session }
  | { kind: "approval"; session: Session; approval: ApprovalItem }
  | { kind: "turn"; session: Session; rid: string }
  | { kind: "note"; text: string };

export class SessionsTree implements vscode.TreeDataProvider<SessionNode> {
  private readonly changed = new vscode.EventEmitter<SessionNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private sessions: Session[] = [];
  private history = new Map<string, string[]>();
  private signedIn = false;

  constructor(private readonly api: AgentApi) {}

  setSignedIn(v: boolean): void {
    this.signedIn = v;
    if (!v) this.sessions = [];
    this.changed.fire(undefined);
  }

  async refresh(): Promise<void> {
    if (!this.signedIn) {
      this.changed.fire(undefined);
      return;
    }
    try {
      this.sessions = await this.api.sessions();
      for (const s of this.sessions) {
        if (s.request_id && !this.history.has(s.name)) {
          try {
            const t = await this.api.sessionTrace(s.name);
            this.history.set(s.name, t.history ?? []);
          } catch {
            /* a session with no turn yet, or the store is down: no history */
          }
        }
      }
    } catch (err) {
      if (!(err instanceof NotSignedIn)) void vscode.window.showWarningMessage(`Sessions: ${String(err instanceof Error ? err.message : err)}`);
    }
    this.changed.fire(undefined);
  }

  forget(name: string): void {
    this.history.delete(name);
  }

  anyBusy(): boolean {
    return this.sessions.some((s) => isBusy(s.state));
  }

  getTreeItem(node: SessionNode): vscode.TreeItem {
    if (node.kind === "note") {
      const item = new vscode.TreeItem(node.text);
      item.contextValue = "note";
      return item;
    }
    if (node.kind === "session") {
      const s = node.session;
      const item = new vscode.TreeItem(`${s.name} — ${s.state}${s.stop_reason ? ` [${s.stop_reason}]` : ""}`, vscode.TreeItemCollapsibleState.Collapsed);
      item.iconPath = new vscode.ThemeIcon(
        s.state === "running" ? "sync~spin" : s.state === "awaiting_approval" ? "question" : s.state === "done" ? "check" : s.state === "error" ? "error" : "circle-outline",
      );
      item.contextValue = isBusy(s.state) ? "session-busy" : "session";
      item.tooltip = `${s.thread}\nrequest ${s.request_id || "—"}\n${s.approvals.length} pending approval(s)`;
      item.command = { command: "titusAgent.openChat", title: "Open chat", arguments: [s.name] };
      return item;
    }
    if (node.kind === "approval") {
      const a = node.approval;
      const item = new vscode.TreeItem(`$(question) ${a.title}`);
      item.description = a.detail.slice(0, 80);
      item.tooltip = new vscode.MarkdownString(`**${a.title}**\n\n\`\`\`${a.lang ?? ""}\n${a.detail}\n\`\`\`\n\n${a.record ? `record ${a.record}` : ""}`);
      item.contextValue = "approval";
      return item;
    }
    const item = new vscode.TreeItem(`turn ${node.rid.slice(0, 12)}`);
    item.contextValue = "turn";
    item.iconPath = new vscode.ThemeIcon("history");
    item.command = { command: "titusAgent.openTrace", title: "Open trace", arguments: [{ rid: node.rid }] };
    return item;
  }

  getChildren(node?: SessionNode): SessionNode[] {
    if (!node) {
      if (!this.signedIn) return [{ kind: "note", text: "Sign in to see sessions" }];
      if (!this.sessions.length) return [{ kind: "note", text: "No sessions yet — Ask the agent" }];
      return this.sessions.map((session) => ({ kind: "session", session }));
    }
    if (node.kind !== "session") return [];
    const s = node.session;
    const approvals: SessionNode[] = s.approvals.map((approval) => ({ kind: "approval", session: s, approval }));
    const turns: SessionNode[] = [...(this.history.get(s.name) ?? [])].reverse().map((rid) => ({ kind: "turn", session: s, rid }));
    return [...approvals, ...turns];
  }
}
