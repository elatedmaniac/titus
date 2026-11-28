import * as vscode from "vscode";
import type { AgentApi } from "../api";
import { NotSignedIn } from "../auth";
import { reviewLine, summaryLabel } from "../model/trace";
import type { Trace, TraceSummary } from "../types";

export type RequestNode = { kind: "request"; trace: TraceSummary } | { kind: "note"; text: string };

export class RequestsTree implements vscode.TreeDataProvider<RequestNode> {
  private readonly changed = new vscode.EventEmitter<RequestNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private traces: TraceSummary[] = [];
  private signedIn = false;

  constructor(private readonly api: AgentApi) {}

  setSignedIn(v: boolean): void {
    this.signedIn = v;
    if (!v) this.traces = [];
    this.changed.fire(undefined);
  }

  async refresh(): Promise<void> {
    if (!this.signedIn) return;
    try {
      this.traces = (await this.api.traces(50)).traces;
    } catch (err) {
      if (!(err instanceof NotSignedIn)) void vscode.window.showWarningMessage(`Requests: ${String(err instanceof Error ? err.message : err)}`);
    }
    this.changed.fire(undefined);
  }

  getTreeItem(node: RequestNode): vscode.TreeItem {
    if (node.kind === "note") return new vscode.TreeItem(node.text);
    const t = node.trace;
    const item = new vscode.TreeItem(summaryLabel(t));
    item.description = reviewLine(t as unknown as Trace);
    item.iconPath = new vscode.ThemeIcon(t.state === "running" ? "sync~spin" : t.state === "awaiting_approval" ? "question" : t.state === "error" ? "error" : "pulse");
    item.contextValue = "request";
    item.tooltip = `${t.rid}\n${t.email}\n${t.thread}\nstarted ${t.started}${t.finished ? `\nfinished ${t.finished}` : ""}\n${t.facts_count} facts`;
    item.command = { command: "titusAgent.openTrace", title: "Open trace", arguments: [{ rid: t.rid }] };
    return item;
  }

  getChildren(node?: RequestNode): RequestNode[] {
    if (node) return [];
    if (!this.signedIn) return [{ kind: "note", text: "Sign in to see requests" }];
    if (!this.traces.length) return [{ kind: "note", text: "No recent requests (the index fills as turns run)" }];
    return this.traces.map((trace) => ({ kind: "request", trace }));
  }
}
