import * as crypto from "node:crypto";
import * as vscode from "vscode";
import type { AgentApi } from "../api";
import { ApiError } from "../api";
import { fixtureName, goTestFrom } from "../model/rules";
import { renameSpecId, saveMessage, saveStep, specId, type SaveState } from "../model/source";
import type { FactSource, FactTriple, RuleFixture, RuleProgram, SavedRequest } from "../types";
import { PROGRAM_FILES, RULE_PROGRAMS } from "../types";

// Messages the webview may send; anything else is dropped.
type Inbound =
  | { type: "load" }
  | { type: "run"; program: RuleProgram; useFile: boolean; programText?: string; rules: string; facts?: FactTriple[]; source?: FactSource; decls?: Record<string, number> }
  | { type: "check"; program: RuleProgram; useFile: boolean; programText?: string; rules: string; target: "rules" | "program" }
  | { type: "facts"; source: FactSource; limit?: number }
  | { type: "score"; program: RuleProgram; useFile: boolean; programText?: string; rules: string; limit?: number }
  | { type: "propose"; rule: string }
  | { type: "copyGoTest"; name: string; fixture: RuleFixture }
  | { type: "exportFixture"; name: string; fixture: RuleFixture }
  | { type: "openSource"; program: RuleProgram; line: number }
  | { type: "workspaceFile"; program: RuleProgram }
  | { type: "sourceCheck"; spec_yaml: string }
  | { type: "sourceSend"; spec_yaml: string; operation: string; params: Record<string, string | number | boolean> }
  | { type: "sourceProject"; operation_yaml: string; text: string; format?: "json" | "csv" }
  | { type: "seedSpec" }
  | { type: "saveSpec"; spec_yaml: string }
  | { type: "saveRequest"; request: SavedRequest }
  | { type: "deleteRequest"; name: string }
  | { type: "unregister"; id: string };

const COLLECTION_KEY = "titusAgent.rules.collection";
const REGISTERED_KEY = "titusAgent.rules.registered";
const MAX_TEXT = 200_000;

const isStr = (v: unknown, max = MAX_TEXT): v is string => typeof v === "string" && v.length <= max;
const isProgram = (v: unknown): v is RuleProgram => typeof v === "string" && (RULE_PROGRAMS as readonly string[]).includes(v);
const isArgs = (v: unknown): boolean => Array.isArray(v) && v.every((x) => typeof x === "string" || typeof x === "number" || typeof x === "boolean");
const isTriples = (v: unknown): v is FactTriple[] =>
  Array.isArray(v) && v.length <= 2000 && v.every((t) => Array.isArray(t) && t.length === 3 && typeof t[0] === "string" && isArgs(t[1]) && typeof t[2] === "string");
const isPairs = (v: unknown): boolean => Array.isArray(v) && v.every((t) => Array.isArray(t) && t.length >= 2 && typeof t[0] === "string" && isArgs(t[1]));
const isDecls = (v: unknown): v is Record<string, number> =>
  !!v && typeof v === "object" && !Array.isArray(v) && Object.values(v as object).every((n) => Number.isInteger(n) && (n as number) >= 0 && (n as number) <= 16);
const isParams = (v: unknown): v is Record<string, string | number | boolean> =>
  !!v && typeof v === "object" && !Array.isArray(v) && Object.values(v as object).every((x) => typeof x === "string" || typeof x === "number" || typeof x === "boolean");

function isSource(v: unknown): v is FactSource {
  if (!v || typeof v !== "object") return false;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length === 1 && ["ticket", "thread", "rid"].includes(keys[0] as string)) return isStr(o[keys[0] as string], 200);
  return typeof o["corpus"] === "string" && ["claims", "research-graph", "joern", "congress"].includes(o["corpus"]) && (o["subject"] === undefined || isStr(o["subject"], 400)) && (o["sample"] === undefined || Number.isInteger(o["sample"]));
}

function isFixture(v: unknown): v is RuleFixture {
  if (!v || typeof v !== "object") return false;
  const f = v as Record<string, unknown>;
  return isProgram(f["program"]) && isTriples(f["facts"]) && isPairs(f["expect"]) && isPairs(f["forbid"]) && (f["rules"] === undefined || isStr(f["rules"])) && (f["program_text"] === undefined || isStr(f["program_text"]));
}

function isSaved(v: unknown): v is SavedRequest {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  return isStr(r["name"], 120) && (r["name"] as string).trim() !== "" && isStr(r["spec_yaml"]) && isStr(r["operation"], 40) && isParams(r["params"]) && isStr(r["saved"], 40);
}

export type Preset = { rid?: string; program?: RuleProgram; tab?: "rules" | "source" };

export class RulesPanel {
  private static readonly open = new Map<string, RulesPanel>();
  private readonly panel: vscode.WebviewPanel;

  static rethemeAll(): void {
    for (const p of RulesPanel.open.values()) p.panel.webview.html = p.html();
  }

  /** One workbench; `rid` preselects that request's facts as the source, `program` the
   * program to edit, `tab` the Rules or Source page. */
  static show(ctx: vscode.ExtensionContext, api: AgentApi, preset: Preset = {}): void {
    const key = "rules";
    const existing = RulesPanel.open.get(key);
    if (existing) {
      existing.panel.reveal();
      if (preset.rid || preset.program || preset.tab) void existing.panel.webview.postMessage({ type: "preset", ...preset });
      return;
    }
    const panel = new RulesPanel(ctx, api, preset);
    RulesPanel.open.set(key, panel);
    panel.panel.onDidDispose(() => RulesPanel.open.delete(key));
  }

  private constructor(
    private readonly ctx: vscode.ExtensionContext,
    private readonly api: AgentApi,
    private preset: Preset,
  ) {
    this.panel = vscode.window.createWebviewPanel("titusAgent.rules", "Rules workbench", vscode.ViewColumn.Active, {
      enableScripts: true,
      localResourceRoots: [vscode.Uri.joinPath(ctx.extensionUri, "dist", "media")],
      retainContextWhenHidden: true,
    });
    this.panel.webview.onDidReceiveMessage((raw: unknown) => void this.onMessage(raw));
    this.panel.webview.html = this.html();
  }

  private post(msg: Record<string, unknown>): void {
    void this.panel.webview.postMessage(msg);
  }

  private fail(what: string, err: unknown): void {
    const message = err instanceof ApiError ? `${err.status} ${err.message}` : err instanceof Error ? err.message : String(err);
    this.post({ type: "error", what, message });
  }

  private async onMessage(raw: unknown): Promise<void> {
    if (!raw || typeof raw !== "object") return;
    const m = raw as Partial<Inbound> & Record<string, unknown>;
    try {
      switch (m.type) {
        case "load":
          return await this.load();
        case "run": {
          if (!isProgram(m.program) || !isStr(m.rules, 8_000)) return;
          if (m.facts !== undefined && !isTriples(m.facts)) return;
          if (m.source !== undefined && !isSource(m.source)) return;
          if (m.decls !== undefined && !isDecls(m.decls)) return;
          const program_text = await this.programText(m.program, Boolean(m.useFile), m.programText);
          this.post({ type: "busy", what: "run" });
          const result = await this.api.rulesEval({ program: m.program, program_text, rules: m.rules || undefined, decls: m.decls, facts: m.source ? undefined : m.facts ?? [], source: m.source, baseline: true });
          return this.post({ type: "evalResult", result, facts: m.facts ?? null });
        }
        case "check": {
          if (!isProgram(m.program) || !isStr(m.rules, 8_000) || (m.target !== "rules" && m.target !== "program")) return;
          const program_text = await this.programText(m.program, Boolean(m.useFile), m.programText);
          const result = await this.api.rulesCheck({ program: m.program, program_text, rules: m.rules || undefined, target: m.target });
          return this.post({ type: "checkResult", result, target: m.target });
        }
        case "facts": {
          if (!isSource(m.source)) return;
          const limit = Number.isInteger(m.limit) ? Math.min(400, Math.max(1, m.limit as number)) : 200;
          this.post({ type: "busy", what: "facts" });
          return this.post({ type: "factsResult", result: await this.api.rulesFacts(m.source, limit) });
        }
        case "score": {
          if (!isProgram(m.program) || !isStr(m.rules, 8_000)) return;
          const program_text = await this.programText(m.program, Boolean(m.useFile), m.programText);
          this.post({ type: "busy", what: "score" });
          const result = await this.api.rulesScore({ program: m.program, program_text, rules: m.rules || undefined, corpus: "claims", split: "dev", limit: Number.isInteger(m.limit) ? (m.limit as number) : 60 });
          return this.post({ type: "scoreResult", result });
        }
        case "propose":
          if (isStr(m.rule, 8_000)) return await this.propose(m.rule);
          return;
        case "copyGoTest":
          if (!isStr(m.name, 80) || !isFixture(m.fixture)) return;
          await vscode.env.clipboard.writeText(goTestFrom(m.fixture, m.name));
          void vscode.window.showInformationMessage("Go test copied: paste it into discord-bot/reasoner/main_test.go.");
          return;
        case "exportFixture":
          if (isStr(m.name, 80) && isFixture(m.fixture)) return await this.exportFixture(m.name, m.fixture);
          return;
        case "openSource":
          if (isProgram(m.program) && Number.isInteger(m.line)) return await this.openSource(m.program, m.line as number);
          return;
        case "workspaceFile":
          if (!isProgram(m.program)) return;
          return this.post({ type: "workspaceFile", program: m.program, text: await this.readWorkspace(`discord-bot/reasoner/${PROGRAM_FILES[m.program]}`) });
        case "sourceCheck":
          if (!isStr(m.spec_yaml, 64_000)) return;
          return this.post({ type: "sourceCheckResult", result: await this.api.sourceCheck(m.spec_yaml) });
        case "sourceSend":
          if (!isStr(m.spec_yaml, 64_000) || !isStr(m.operation, 40) || !isParams(m.params)) return;
          this.post({ type: "busy", what: "send" });
          return this.post({ type: "sendResult", result: await this.api.sourceSend({ spec_yaml: m.spec_yaml, operation: m.operation, params: m.params }) });
        case "sourceProject":
          if (!isStr(m.operation_yaml, 64_000) || !isStr(m.text, 2_000_000) || (m.format !== undefined && m.format !== "json" && m.format !== "csv")) return;
          return this.post({ type: "projectResult", result: await this.api.sourceProject({ operation_yaml: m.operation_yaml, text: m.text, format: m.format }) });
        case "seedSpec":
          return await this.seedSpec();
        case "saveSpec":
          if (isStr(m.spec_yaml, 64_000)) return await this.saveSpec(m.spec_yaml);
          return;
        case "saveRequest": {
          if (!isSaved(m.request)) return;
          const list = this.collection().filter((r) => r.name !== (m.request as SavedRequest).name);
          list.unshift(m.request);
          await this.ctx.workspaceState.update(COLLECTION_KEY, list.slice(0, 100));
          return this.post({ type: "collection", requests: this.collection(), registered: this.registered() });
        }
        case "unregister": {
          if (!isStr(m.id, 40)) return;
          await this.api.sourceUnregister(m.id);
          await this.setRegistered(m.id, false);
          void vscode.window.showInformationMessage(`Unregistered ${m.id} from the running bot (the workspace file stays).`);
          return await this.load();
        }
        case "deleteRequest":
          if (!isStr(m.name, 120)) return;
          await this.ctx.workspaceState.update(COLLECTION_KEY, this.collection().filter((r) => r.name !== m.name));
          return this.post({ type: "collection", requests: this.collection(), registered: this.registered() });
      }
    } catch (err) {
      this.fail(String(m.type), err);
    }
  }

  private collection(): SavedRequest[] {
    const v = this.ctx.workspaceState.get<unknown>(COLLECTION_KEY, []);
    return Array.isArray(v) ? v.filter(isSaved) : [];
  }

  private async load(): Promise<void> {
    this.post({ type: "collection", requests: this.collection(), registered: this.registered() });
    this.post({ type: "programs", programs: await this.api.rulesPrograms() });
    if (this.preset.rid || this.preset.program || this.preset.tab) {
      this.post({ type: "preset", ...this.preset });
      this.preset = {};
    }
  }

  private workspaceUri(rel: string): vscode.Uri | null {
    const root = vscode.workspace.workspaceFolders?.[0]?.uri;
    return root ? vscode.Uri.joinPath(root, ...rel.split("/")) : null;
  }

  private async readWorkspace(rel: string): Promise<string> {
    const uri = this.workspaceUri(rel);
    if (!uri) throw new Error("open the titus repository as the workspace to use its files");
    // An unsaved edit in an open editor wins over the file on disk.
    const doc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
    if (doc) return doc.getText();
    return new TextDecoder().decode(await vscode.workspace.fs.readFile(uri));
  }

  /** The override to send: the workspace .mg (read fresh), the panel's editor text, or none. */
  private async programText(program: RuleProgram, useFile: boolean, edited?: string): Promise<string | undefined> {
    if (useFile) return this.readWorkspace(`discord-bot/reasoner/${PROGRAM_FILES[program]}`);
    return isStr(edited, 24_000) && edited.trim() ? edited : undefined;
  }

  private async openSource(program: RuleProgram, line: number): Promise<void> {
    const uri = this.workspaceUri(`discord-bot/reasoner/${PROGRAM_FILES[program]}`);
    if (!uri) throw new Error("no workspace folder");
    const doc = await vscode.workspace.openTextDocument(uri);
    const pos = new vscode.Position(Math.max(0, Math.min(line - 1, doc.lineCount - 1)), 0);
    await vscode.window.showTextDocument(doc, { viewColumn: vscode.ViewColumn.Beside, selection: new vscode.Range(pos, pos) });
  }

  private async exportFixture(name: string, fixture: RuleFixture): Promise<void> {
    const dir = this.workspaceUri("discord-bot/reasoner/testdata");
    if (!dir) throw new Error("no workspace folder");
    const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.joinPath(dir, `${fixtureName(name)}.json`), filters: { "Rule fixture": ["json"] }, saveLabel: "Export fixture" });
    if (!target) return;
    await vscode.workspace.fs.writeFile(target, new TextEncoder().encode(JSON.stringify(fixture, null, 2) + "\n"));
    void vscode.window.showInformationMessage(`Fixture written: ${vscode.workspace.asRelativePath(target)} (go test runs it as TestFixtures).`);
  }

  private async propose(rule: string): Promise<void> {
    const name = await vscode.window.showInputBox({ prompt: "Rule name (its name comment)", validateInput: (v) => (v.trim().length >= 3 && v.length <= 80 ? null : "3-80 characters") });
    if (!name) return;
    const meaning = await vscode.window.showInputBox({ prompt: "What the head predicate means, in one sentence" });
    if (!meaning) return;
    const argsText = await vscode.window.showInputBox({ prompt: "The head's arguments with kinds, in order: name:kind, name:kind (e.g. child:entity, parent:entity)" });
    if (!argsText) return;
    const pairs = argsText.split(",").map((s) => s.trim().split(":").map((x) => x.trim()));
    if (pairs.some((p) => p.length !== 2 || !p[0] || !p[1])) throw new Error("arguments must be name:kind pairs");
    const args = pairs.map((p) => p[0] as string);
    const kinds = Object.fromEntries(pairs.map((p) => [p[0] as string, p[1] as string]));
    const single = await vscode.window.showQuickPick(["(none)", ...args], { placeHolder: "The single-valued argument, if any" });
    if (single === undefined) return;
    const result = await this.api.rulesPropose({ name: name.trim(), rule, meaning: meaning.trim(), args, kinds, single: single === "(none)" ? null : single });
    this.post({ type: "proposed", result });
    void vscode.window.showInformationMessage(`Proposed ${result.name} (${result.status}): decide it with /rules in Discord.`);
  }

  private async seedSpec(): Promise<void> {
    const root = vscode.workspace.workspaceFolders?.[0];
    if (!root) throw new Error("no workspace folder");
    const files = await vscode.workspace.findFiles(new vscode.RelativePattern(root, "discord-bot/sources/*.yaml"), undefined, 100);
    const pick = await vscode.window.showQuickPick(
      files.map((u) => ({ label: vscode.workspace.asRelativePath(u), uri: u })),
      { placeHolder: files.length ? "Seed the editor from a source spec" : "No discord-bot/sources/*.yaml in this workspace" },
    );
    if (!pick) return;
    const text = new TextDecoder().decode(await vscode.workspace.fs.readFile(pick.uri));
    this.post({ type: "specSeed", spec_yaml: text, file: pick.label });
  }

  private registered(): string[] {
    const v = this.ctx.workspaceState.get<unknown>(REGISTERED_KEY, []);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  }

  private async setRegistered(id: string, on: boolean): Promise<void> {
    const rest = this.registered().filter((x) => x !== id);
    await this.ctx.workspaceState.update(REGISTERED_KEY, on ? [id, ...rest] : rest);
  }

  /** Save = write discord-bot/sources/<id>.yaml, then register it with the running bot (saveStep). */
  private async saveSpec(initial: string): Promise<void> {
    let spec = initial;
    const first = specId(spec);
    if (!first) throw new Error("the spec needs a top-level id: (a-z, 0-9, _)");
    const dir = this.workspaceUri("discord-bot/sources");
    if (!dir) throw new Error("no workspace folder");
    let state: SaveState = saveStep({ step: "idle" }, { kind: "start", id: first });
    while (state.step === "writing") {
      const target = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.joinPath(dir, `${state.id}.yaml`), filters: { "Source spec": ["yaml"] }, saveLabel: "Save and register" });
      if (!target) {
        state = saveStep(state, { kind: "cancelled" });
        break;
      }
      await vscode.workspace.fs.writeFile(target, new TextEncoder().encode(spec.endsWith("\n") ? spec : spec + "\n"));
      state = saveStep(state, { kind: "written" });
      this.post({ type: "saveState", state });
      try {
        const r = await this.api.sourceRegister(spec);
        state = saveStep(state, { kind: "registered", status: r.status, note: r.note });
        await this.setRegistered(r.id, true);
        this.post({ type: "registered", result: r });
        await this.load(); // the new predicates reach the kind picker and decls
      } catch (err) {
        state = saveStep(state, { kind: "error", status: err instanceof ApiError ? err.status : 0, message: err instanceof Error ? err.message : String(err) });
      }
      this.post({ type: "saveState", state });
      if (state.step !== "conflict") break;
      const pick = await vscode.window.showWarningMessage(saveMessage(state) ?? "", "Rename id", "Why?");
      if (pick === "Why?") {
        void vscode.window.showInformationMessage(
          `${state.id} ships inside the bot image (discord-bot/sources/${state.id}.yaml at build time). A running bot will not replace a baked spec with different content: rebuild the image to change it, or rename the draft to run it beside the baked one.`,
          { modal: true },
        );
        break;
      }
      if (pick !== "Rename id") break;
      const renamed = await vscode.window.showInputBox({ prompt: "New source id", value: `${state.id}_draft`, validateInput: (v) => (/^[a-z][a-z0-9_]{1,30}$/.test(v) ? null : "a-z, 0-9, _ (2-31 characters)") });
      if (!renamed) break;
      spec = renameSpecId(spec, renamed);
      this.post({ type: "specSeed", spec_yaml: spec, file: `${renamed}.yaml` });
      state = saveStep(state, { kind: "renamed", id: renamed });
    }
    const msg = saveMessage(state);
    if (!msg) return;
    if (state.step === "live") void vscode.window.showInformationMessage(msg);
    else if (state.step !== "conflict") void vscode.window.showErrorMessage(msg);
  }

  private html(): string {
    const w = this.panel.webview;
    const nonce = crypto.randomBytes(16).toString("base64");
    const script = w.asWebviewUri(vscode.Uri.joinPath(this.ctx.extensionUri, "dist", "media", "rules.js"));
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
<title>Rules</title></head>
<body class="theme-${theme}"><div id="app" aria-live="polite"><div class="error-box" style="border-color:var(--edge);color:var(--dim)">loading the rules workbench…</div></div>
<script nonce="${nonce}" src="${script}"></script></body></html>`;
  }
}
