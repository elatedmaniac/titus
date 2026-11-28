import * as vscode from "vscode";
import type { AgentApi } from "../api";
import type { RuleProgram, RulesPrograms } from "../types";

/** The Mangle rules view: one row per program, one for the source workbench. Each row opens
 * the workbench with that program (or the Source tab) selected. Rule counts come from the bot
 * once signed in; before that the six programs are listed by name. */
export type RulesNode = { kind: "program"; program: RuleProgram } | { kind: "source" } | { kind: "hint" };

const PROGRAMS: { program: RuleProgram; what: string }[] = [
  { program: "research", what: "conclusions over tool facts" },
  { program: "verdicts", what: "each claim's verdict" },
  { program: "operational", what: "claims about this request's own run" },
  { program: "loop", what: "when an unattended goal run stops" },
  { program: "next", what: "lookups that would fill gaps" },
  { program: "runbooks", what: "advice from earlier goals" },
];

export class RulesTree implements vscode.TreeDataProvider<RulesNode> {
  private readonly changed = new vscode.EventEmitter<RulesNode | undefined>();
  readonly onDidChangeTreeData = this.changed.event;
  private programs: RulesPrograms | null = null;
  private offline = false;

  constructor(private readonly api: AgentApi) {}

  refresh(): void {
    this.programs = null;
    this.changed.fire(undefined);
  }

  getTreeItem(node: RulesNode): vscode.TreeItem {
    if (node.kind === "source") {
      const item = new vscode.TreeItem("Source workbench");
      item.description = "fetch an endpoint → project to facts";
      item.iconPath = new vscode.ThemeIcon("cloud-download");
      item.command = { command: "titusAgent.openRules", title: "Open", arguments: [{ tab: "source" }] };
      item.contextValue = "rules-source";
      return item;
    }
    if (node.kind === "hint") {
      const item = new vscode.TreeItem(this.offline ? "sign in to see rule counts" : "loading…");
      item.iconPath = new vscode.ThemeIcon(this.offline ? "account" : "sync~spin");
      if (this.offline) item.command = { command: "titusAgent.signIn", title: "Sign in" };
      return item;
    }
    const meta = PROGRAMS.find((p) => p.program === node.program);
    const info = this.programs?.programs.find((p) => p.name === node.program);
    const item = new vscode.TreeItem(node.program);
    item.description = info ? `${info.rules.length} rules · ${meta?.what ?? ""}` : (meta?.what ?? "");
    item.tooltip = info ? `${info.file}\n${Object.keys(info.declared).length} declared predicates` : undefined;
    item.iconPath = new vscode.ThemeIcon("beaker");
    item.command = { command: "titusAgent.openRules", title: "Open", arguments: [{ program: node.program }] };
    item.contextValue = "rules-program";
    return item;
  }

  async getChildren(node?: RulesNode): Promise<RulesNode[]> {
    if (node) return [];
    if (this.programs === null && !this.offline) {
      try {
        this.programs = await this.api.rulesPrograms();
        this.offline = false;
      } catch {
        this.offline = true; // not signed in, or the bot is unreachable: names only
      }
    }
    const rows: RulesNode[] = PROGRAMS.map((p) => ({ kind: "program", program: p.program }));
    rows.push({ kind: "source" });
    if (this.offline) rows.push({ kind: "hint" });
    return rows;
  }

  /** Called when the sign-in state changes so counts (re)load. */
  identityChanged(): void {
    this.offline = false;
    this.refresh();
  }
}
