import * as vscode from "vscode";
import type { Logs } from "../logs";
import { FILTER_KEYS } from "../model/logQuery";

export type FilterNode = { key: (typeof FILTER_KEYS)[number] | "tail" };

const HINTS: Record<(typeof FILTER_KEYS)[number], string> = {
  since: "15m, 2h, 3d or an ISO-8601 time",
  until: "ISO-8601 time (default: now)",
  rid: "a request id (6-32 hex)",
  logger: "a logger name prefix, e.g. discord-bot.agent",
  level: "DEBUG, INFO, WARNING, ERROR, CRITICAL",
  text: "text the line must contain",
};

export class LogsFilterTree implements vscode.TreeDataProvider<FilterNode> {
  private readonly changed = new vscode.EventEmitter<FilterNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;

  constructor(private readonly logs: Logs) {
    logs.onDidChange(() => this.changed.fire(undefined));
  }

  getTreeItem(node: FilterNode): vscode.TreeItem {
    if (node.key === "tail") {
      const item = new vscode.TreeItem(this.logs.isTailing ? "tailing…" : "not tailing");
      item.iconPath = new vscode.ThemeIcon(this.logs.isTailing ? "debug-continue" : "debug-pause");
      item.command = { command: "titusAgent.tailLogs", title: "Tail logs" };
      return item;
    }
    const value = this.logs.filter[node.key];
    const item = new vscode.TreeItem(node.key);
    item.description = value ? String(value) : `— ${HINTS[node.key]}`;
    item.iconPath = new vscode.ThemeIcon(value ? "filter-filled" : "filter");
    item.command = { command: "titusAgent.setLogFilter", title: "Set", arguments: [node.key] };
    item.contextValue = "filter";
    return item;
  }

  getChildren(): FilterNode[] {
    return [{ key: "tail" }, ...FILTER_KEYS.map((key) => ({ key }))];
  }
}
