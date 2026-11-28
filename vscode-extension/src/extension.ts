import * as vscode from "vscode";
import { AgentApi, ApiError, EventLoop } from "./api";
import { AccessAuth, NotSignedIn } from "./auth";
import { BaseUrlNotSet, ensureBaseUrl, normalizeBaseUrl, validateBaseUrl } from "./baseUrl";
import { Logs } from "./logs";
import { FILTER_KEYS, LEVELS } from "./model/logQuery";
import { Status } from "./status";
import type { ApiEvent } from "./types";
import { LogsFilterTree } from "./views/logsFilterTree";
import { RequestsTree } from "./views/requestsTree";
import { SessionsTree, type SessionNode } from "./views/sessionsTree";
import { ChatPanel, TranscriptStore, type ChatDeps } from "./views/chatPanel";
import { TracePanel } from "./views/tracePanel";
import { RulesPanel, type Preset } from "./views/rulesPanel";
import { RulesTree } from "./views/rulesTree";
import { diagnosticsToVscode } from "./model/rules";
import type { RuleProgram } from "./types";
import { PROGRAM_FILES } from "./types";
import type { RequestNode } from "./views/requestsTree";
import { registerMangleLanguage } from "./mangleLanguage";
import { LEGACY_EXTENSION_ID, SECTION, contributedKeys, folderScopedKeys, migrateSettings, noticeLegacyExtension, type MigrationHost } from "./migrate";

const RID = /^[0-9a-f]{6,32}$/;

export function activate(ctx: vscode.ExtensionContext): void {
  const config = () => vscode.workspace.getConfiguration(SECTION);
  const baseUrl = () => normalizeBaseUrl(config().get("baseUrl", ""));
  const out = vscode.window.createOutputChannel("Titus Agent", { log: true });
  const auth = new AccessAuth(ctx, baseUrl);
  const api = new AgentApi(auth, baseUrl, out);
  const logs = new Logs(api, () => ({ window: String(config().get("logWindow", "15m")), tailSeconds: Number(config().get("logTailSeconds", 5)) }));
  const status = new Status();
  const sessions = new SessionsTree(api);
  const requests = new RequestsTree(api);
  const filters = new LogsFilterTree(logs);
  const rulesTree = new RulesTree(api);
  const loops = new Map<string, EventLoop>();
  const transcripts = new TranscriptStore(ctx, baseUrl);
  const theme = () => (String(config().get("theme", "cyberpunk")) === "vscode" ? "vscode" : "cyberpunk");
  ctx.subscriptions.push(out, logs, status);

  // Settings set under the extension's previous name are copied once per scope; the sign-in
  // cannot be (src/migrate.ts). Not awaited: activation does not wait on settings writes.
  const migrationHost: MigrationHost = {
    keys: contributedKeys(ctx.extension.packageJSON),
    folderKeys: folderScopedKeys(ctx.extension.packageJSON),
    getConfiguration: (section, scope) => vscode.workspace.getConfiguration(section, scope),
    // A single-folder window keeps folder and workspace settings in one file.
    folders: vscode.workspace.workspaceFile ? (vscode.workspace.workspaceFolders ?? []) : [],
    hasWorkspace: Boolean(vscode.workspace.workspaceFolders?.length || vscode.workspace.workspaceFile),
    globalState: ctx.globalState,
    workspaceState: ctx.workspaceState,
    log: (message) => out.info(message),
    notify: (message) => void vscode.window.showInformationMessage(message),
    legacyExtensionInstalled: () => vscode.extensions.getExtension(LEGACY_EXTENSION_ID) !== undefined,
  };
  void migrateSettings(migrationHost).then(() => noticeLegacyExtension(migrationHost));
  ctx.subscriptions.push(vscode.window.registerTreeDataProvider("titusAgent.sessions", sessions));
  ctx.subscriptions.push(vscode.window.registerTreeDataProvider("titusAgent.requests", requests));
  ctx.subscriptions.push(vscode.window.registerTreeDataProvider("titusAgent.logFilters", filters));
  ctx.subscriptions.push(vscode.window.registerTreeDataProvider("titusAgent.rules", rulesTree));

  // The base URL has no default. Sign-in asks for it when it is unset; anything else that
  // needs it reports that it is missing and offers the same question.
  const askBaseUrl = () =>
    vscode.window.showInputBox({
      title: "Titus Agent: base URL",
      prompt: "The https URL of the agent's API. The sign-in and every request go there and nowhere else.",
      placeHolder: "https://agent.example.com",
      value: baseUrl(),
      ignoreFocusOut: true,
      validateInput: validateBaseUrl,
    });
  const saveBaseUrl = (url: string) => config().update("baseUrl", url, vscode.ConfigurationTarget.Global);

  const fail = (what: string, err: unknown) => {
    if (err instanceof BaseUrlNotSet || (err instanceof NotSignedIn && !baseUrl())) {
      void vscode.window.showWarningMessage(`${what}: the Titus agent's base URL is not set.`, "Set base URL").then((pick) => pick && vscode.commands.executeCommand("titusAgent.setBaseUrl"));
      return;
    }
    if (err instanceof NotSignedIn) {
      void vscode.window.showWarningMessage("Sign in to the Titus agent first.", "Sign in").then((pick) => pick && vscode.commands.executeCommand("titusAgent.signIn"));
      return;
    }
    const msg = err instanceof ApiError ? `${err.status}: ${err.message}` : err instanceof Error ? err.message : String(err);
    out.error(`${what}: ${msg}`);
    void vscode.window.showErrorMessage(`${what}: ${msg}`);
  };

  const refreshAll = async () => {
    await Promise.all([sessions.refresh(), requests.refresh()]);
    rulesTree.identityChanged();
    status.setBusy(sessions.anyBusy());
  };

  const chatDeps: ChatDeps = {
    ctx,
    api,
    store: transcripts,
    out,
    theme,
    pollSeconds: () => Number(config().get("pollSeconds", 25)),
    onChanged: () => void refreshAll(),
  };
  const openChat = async (name?: string) => {
    if (!(await auth.isSignedIn())) throw new NotSignedIn();
    let target = name;
    if (!target) {
      const existing = (await api.sessions()).map((s) => s.name);
      const pick = await vscode.window.showQuickPick([{ label: "$(add) New session…", new: true }, ...existing.map((n) => ({ label: n }))], { placeHolder: "Open a chat with the agent" });
      if (!pick) return;
      target = pick.label;
      if ((pick as { new?: boolean }).new) {
        const typed = await vscode.window.showInputBox({
          prompt: "Session name (a conversation; same name = same ticket)",
          validateInput: (v) => (v.trim().length && v.length <= 80 && /^[\x20-\x7e]+$/.test(v) ? null : "1-80 printable characters"),
        });
        if (!typed) return;
        target = typed.trim();
      }
    }
    ChatPanel.show(chatDeps, target);
  };
  ctx.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration(`${SECTION}.baseUrl`)) void auth.baseUrlChanged();
      if (e.affectsConfiguration(`${SECTION}.theme`)) {
        ChatPanel.rethemeAll();
        TracePanel.rethemeAll();
        RulesPanel.rethemeAll();
      }
    }),
  );

  const syncIdentity = async () => {
    if (!(await auth.isSignedIn())) {
      status.setIdentity(null);
      sessions.setSignedIn(false);
      requests.setSignedIn(false);
      return;
    }
    try {
      const me = await api.identity();
      status.setIdentity(me.email);
      sessions.setSignedIn(true);
      requests.setSignedIn(true);
      await refreshAll();
    } catch (err) {
      status.setIdentity(null);
      sessions.setSignedIn(false);
      requests.setSignedIn(false);
      if (!(err instanceof NotSignedIn)) fail("Identity", err);
    }
  };
  ctx.subscriptions.push(auth.onDidChange(() => void syncIdentity()));
  void syncIdentity();
  const poll = setInterval(() => void refreshAll(), 15_000);
  ctx.subscriptions.push({ dispose: () => clearInterval(poll) });

  const follow = (name: string) => {
    loops.get(name)?.stop();
    const loop = new EventLoop(
      api,
      name,
      () => Number(config().get("pollSeconds", 25)),
      (e: ApiEvent) => {
        if (e.kind === "tool.done") out.info(`[${name}] ${String(e["tool"])}(${String(e["args"])}) → ${String(e["outcome"])}`);
        else if (e.kind === "approval.asked") {
          const a = e["approval"] as { id: string; title: string; detail: string };
          out.warn(`[${name}] approval asked: ${a.title}`);
          void vscode.window.showWarningMessage(`${name}: ${a.title}`, "Approve", "Decline", "Open trace").then((pick) => {
            if (pick === "Approve" || pick === "Decline") void decide(name, a.id, pick === "Approve");
            else if (pick === "Open trace") void TracePanel.show(ctx, api, { session: name }, () => Number(config().get("tracePollSeconds", 3)));
          });
        } else out.info(`[${name}] ${e.kind}${e["stop_reason"] ? ` (${String(e["stop_reason"])})` : ""}`);
        void sessions.refresh();
      },
      (state) => {
        status.setBusy(state === "running" || state === "awaiting_approval");
        if (state === "done" || state === "error" || state === "cancelled") {
          loops.delete(name);
          sessions.forget(name);
          void refreshAll();
          void api.session(name).then((s) => {
            if (s.text) out.info(`[${name}] answer:\n${s.text}`);
          }, () => undefined);
        }
      },
      out,
    );
    loops.set(name, loop);
    loop.start(0);
  };

  const decide = async (name: string, id: string, approve: boolean) => {
    try {
      await api.decide(name, id, approve);
      out.info(`[${name}] ${approve ? "approved" : "declined"} ${id}`);
      if (!loops.has(name) && !ChatPanel.isOpen(name)) follow(name);
      await refreshAll();
    } catch (err) {
      fail("Decision", err);
    }
  };

  ctx.subscriptions.push(
    vscode.commands.registerCommand("titusAgent.signIn", async () => {
      try {
        await ensureBaseUrl({ current: baseUrl, ask: askBaseUrl, save: saveBaseUrl });
        await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: "Signing in to the Titus agent in your browser…" }, () => auth.signIn());
        void vscode.window.showInformationMessage("Signed in to the Titus agent.");
      } catch (err) {
        fail("Sign-in", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.setBaseUrl", async () => {
      try {
        const answer = await askBaseUrl();
        if (answer === undefined) return;
        await saveBaseUrl(normalizeBaseUrl(answer));
      } catch (err) {
        fail("Base URL", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.signOut", async () => {
      for (const l of loops.values()) l.stop();
      loops.clear();
      await auth.signOut();
    }),
    vscode.commands.registerCommand("titusAgent.refresh", () => void refreshAll()),
    // A person's own third-party API keys (docs/keys-api.md). The value is read with a
    // password box, posted once and never stored by the extension.
    vscode.commands.registerCommand("titusAgent.setApiKey", async () => {
      try {
        const { keys, providers } = await api.keys();
        const held = new Set(keys.map((k) => k.name));
        const pick = await vscode.window.showQuickPick(
          providers.map((p) => ({
            label: p.label,
            description: p.name,
            detail: `${p.where}${p.metered ? " · metered: your own key only" : p.operator_fallback ? " · operator fallback available" : ""}${held.has(p.name) ? " · a key is on file" : ""}`,
            name: p.name,
          })),
          { title: "Which provider is the key for?", matchOnDescription: true },
        );
        if (!pick) return;
        const value = await vscode.window.showInputBox({ title: `API key for ${pick.label}`, password: true, ignoreFocusOut: true, prompt: "Sent once to the agent and sealed per person; never stored by VS Code." });
        if (!value) return;
        const r = await api.setKey(pick.name, value.trim());
        void vscode.window.showInformationMessage(r.verified ? `Key for ${r.name} verified and stored.` : `Key for ${r.name} stored; the provider could not be reached to verify it.`);
      } catch (err) {
        fail("API key", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.clearApiKey", async () => {
      try {
        const { keys } = await api.keys();
        if (!keys.length) return void vscode.window.showInformationMessage("No API keys of yours are on file.");
        const pick = await vscode.window.showQuickPick(
          [...keys.map((k) => ({ label: k.name, description: k.verified_ns ? "verified" : "stored, not verified", name: k.name })), { label: "Remove all", description: `${keys.length} key(s)`, name: "*" }],
          { title: "Which key to remove?" },
        );
        if (!pick) return;
        const r = await api.clearKey(pick.name);
        void vscode.window.showInformationMessage(`Removed ${r.removed} key(s).`);
      } catch (err) {
        fail("API key", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.askAgent", async () => {
      try {
        await openChat();
      } catch (err) {
        fail("Chat", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.openChat", async (arg?: SessionNode | string) => {
      try {
        const name = typeof arg === "string" ? arg : arg && arg.kind !== "note" ? arg.session.name : undefined;
        await openChat(name);
      } catch (err) {
        fail("Chat", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.answerApproval", async (args?: { session?: string; id?: string; approve?: boolean }) => {
      if (args?.session && args.id && typeof args.approve === "boolean") return decide(args.session, args.id, args.approve);
      const all = await api.sessions().catch(() => []);
      const pending = all.flatMap((s) => s.approvals.map((a) => ({ label: `${s.name}: ${a.title}`, description: a.detail.slice(0, 60), session: s.name, id: a.id })));
      if (!pending.length) return void vscode.window.showInformationMessage("Nothing is awaiting approval.");
      const pick = await vscode.window.showQuickPick(pending, { placeHolder: "Which approval?" });
      if (!pick) return;
      const choice = await vscode.window.showQuickPick(["Approve", "Decline"], { placeHolder: pick.label });
      if (choice) await decide(pick.session, pick.id, choice === "Approve");
    }),
    vscode.commands.registerCommand("titusAgent.approve", (node: SessionNode) => node?.kind === "approval" && decide(node.session.name, node.approval.id, true)),
    vscode.commands.registerCommand("titusAgent.decline", (node: SessionNode) => node?.kind === "approval" && decide(node.session.name, node.approval.id, false)),
    vscode.commands.registerCommand("titusAgent.cancelTurn", async (node?: SessionNode) => {
      try {
        let name = node && node.kind !== "note" ? node.session.name : undefined;
        if (!name) {
          const busy = (await api.sessions()).filter((s) => s.state === "running" || s.state === "awaiting_approval").map((s) => s.name);
          name = busy.length === 1 ? busy[0] : await vscode.window.showQuickPick(busy, { placeHolder: "Cancel which turn?" });
        }
        if (!name) return;
        await api.cancel(name);
        loops.get(name)?.stop();
        loops.delete(name);
        await refreshAll();
      } catch (err) {
        fail("Cancel", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.openTrace", async (arg?: { rid?: string; session?: string } | SessionNode) => {
      try {
        let target: { rid?: string; session?: string } | undefined;
        if (arg && "kind" in arg) {
          if (arg.kind === "turn") target = { rid: arg.rid };
          else if (arg.kind === "session" || arg.kind === "approval") target = { session: arg.session.name };
        } else target = arg;
        if (!target?.rid && !target?.session) return vscode.commands.executeCommand("titusAgent.openTraceByRid");
        await TracePanel.show(ctx, api, target, () => Number(config().get("tracePollSeconds", 3)));
      } catch (err) {
        fail("Trace", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.openTraceByRid", async () => {
      const recent = logs.rids().map((r) => ({ label: r }));
      const pick = recent.length ? await vscode.window.showQuickPick([...recent, { label: "$(edit) Type a request id…", type: true }], { placeHolder: "Request id (from the logs)" }) : { label: "", type: true };
      if (!pick) return;
      let rid = pick.label;
      if ((pick as { type?: boolean }).type) {
        const typed = await vscode.window.showInputBox({ prompt: "Request id (rid=… in the logs)", validateInput: (v) => (RID.test(v.trim()) ? null : "6-32 hex characters") });
        if (!typed) return;
        rid = typed.trim();
      }
      try {
        await TracePanel.show(ctx, api, { rid }, () => Number(config().get("tracePollSeconds", 3)));
      } catch (err) {
        fail("Trace", err);
      }
    }),
    vscode.commands.registerCommand("titusAgent.setLogFilter", async (key?: (typeof FILTER_KEYS)[number]) => {
      const which = (key ?? (await vscode.window.showQuickPick([...FILTER_KEYS], { placeHolder: "Which filter?" }))) as (typeof FILTER_KEYS)[number] | undefined;
      if (!which) return;
      let value: string | undefined;
      if (which === "level") value = await vscode.window.showQuickPick(["(none)", ...LEVELS], { placeHolder: "Level" });
      else if (which === "rid" && logs.rids().length) value = await vscode.window.showQuickPick(["(none)", "(type…)", ...logs.rids()], { placeHolder: "Request id" });
      if (value === "(type…)" || value === undefined) value = await vscode.window.showInputBox({ prompt: `${which} (empty clears)`, value: String(logs.filter[which] ?? "") });
      if (value === undefined) return;
      logs.set(which, value === "(none)" ? "" : value);
    }),
    vscode.commands.registerCommand("titusAgent.clearLogFilters", () => logs.clear()),
    vscode.commands.registerCommand("titusAgent.fetchLogs", () => logs.fetch().catch((err) => fail("Logs", err))),
    vscode.commands.registerCommand("titusAgent.tailLogs", () => logs.toggleTail()),
    vscode.commands.registerCommand("titusAgent.openRules", (preset?: Preset) => {
      // From the palette there is no argument; the Mangle rules view passes {program} or {tab}.
      const p: Preset = {};
      if (preset && typeof preset === "object") {
        if (typeof preset.program === "string") p.program = preset.program;
        if (preset.tab === "source" || preset.tab === "rules") p.tab = preset.tab;
        if (typeof preset.rid === "string") p.rid = preset.rid;
      }
      RulesPanel.show(ctx, api, p);
    }),
    vscode.commands.registerCommand("titusAgent.rerunUnderRules", (arg?: RequestNode | { rid?: string }) => {
      const rid = arg && "kind" in arg ? (arg.kind === "request" ? arg.trace.rid : undefined) : arg?.rid;
      RulesPanel.show(ctx, api, rid && RID.test(rid) ? { rid } : {});
    }),
  );

  // Saving a reasoner program checks it on the bot (lint + engine) and marks the editor.
  const mangleDiags = vscode.languages.createDiagnosticCollection("mangle");
  const programOf = new Map(Object.entries(PROGRAM_FILES).map(([p, f]) => [f, p as RuleProgram]));
  ctx.subscriptions.push(
    mangleDiags,
    vscode.workspace.onDidSaveTextDocument(async (doc) => {
      const m = /[\\/]discord-bot[\\/]reasoner[\\/]([a-z]+\.mg)$/.exec(doc.uri.fsPath);
      const program = m ? programOf.get(m[1] as string) : undefined;
      if (!program || !(await auth.isSignedIn())) return;
      try {
        const r = await api.rulesCheck({ program, program_text: doc.getText(), target: "program" });
        const lines = doc.getText().split(/\r?\n/);
        mangleDiags.set(
          doc.uri,
          diagnosticsToVscode(r.diagnostics, lines).map((d) => {
            const v = new vscode.Diagnostic(new vscode.Range(d.range.start.line, d.range.start.character, d.range.end.line, d.range.end.character), d.message, d.severity);
            v.source = d.source;
            return v;
          }),
        );
      } catch (err) {
        out.warn(`mangle check ${program}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => mangleDiags.delete(doc.uri)),
  );

  // Predicate and variable completion, signature help and hover in .mg files, from the
  // bot's published vocabulary and programs. Refetched on sign-in and when a reasoner
  // program is saved (its predicates may have changed).
  const mangle = registerMangleLanguage({
    signedIn: () => auth.isSignedIn(),
    programs: () => api.rulesPrograms(),
    warn: (message) => out.warn(message),
  });
  ctx.subscriptions.push(
    ...mangle.disposables,
    auth.onDidChange(() => mangle.refresh()),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.languageId === "mangle") mangle.refresh();
    }),
  );
}

export function deactivate(): void {
  /* subscriptions dispose */
}
