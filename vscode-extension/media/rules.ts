// The rules workbench: run a Mangle program (core, edited, or the workspace .mg) over facts
// from a hand-written box, a ticket, a thread, a request id or a corpus; see what it derives,
// why (proof tree), and what changed against the core; check, score on the claims dev split,
// propose, and export the run as a Go fixture. The Source tab drafts a sources/*.yaml spec,
// sends it through the bot's own fetch path and projects the rows to facts for a run.
// Every string from the API lands through textContent (ui.el), never innerHTML.

import { checkExpectations, factKey, factLabel, factsToText, fixtureFrom, inspectRules, parseFactLines, premiseRules, proofTree, ruleHues, type ExpectResult, type ProofNode } from "../src/model/rules";
import { factsBlock, operationBlock, paramsForm, parseFactsYaml, readParams, replaceFactsBlock, specSecret, specTemplate, declsFrom, type FormField } from "../src/model/source";
import type {
  CheckResponse,
  DerivedFact,
  Diagnostic,
  EvalResponse,
  FactSource,
  FactTriple,
  FactsResponse,
  ProjectResponse,
  RuleProgram,
  RulesPrograms,
  SavedRequest,
  ScoreResponse,
  SendResponse,
  SourceCheckResponse,
} from "../src/types";
import { el, fmtMs } from "./ui";

interface VsCodeApi {
  postMessage(msg: unknown): void;
}
declare function acquireVsCodeApi(): VsCodeApi;

const vscode = acquireVsCodeApi();
const app = document.getElementById("app") as HTMLElement;

type FactTab = "hand" | "ticket" | "thread" | "rid" | "corpus";

const S = {
  programs: null as RulesPrograms | null,
  program: "research" as RuleProgram,
  useFile: false,
  edited: "",
  rules: "",
  factTab: "hand" as FactTab,
  ref: "",
  corpus: "claims" as "claims" | "research-graph" | "joern" | "congress",
  sample: 0,
  loaded: null as FactsResponse | null,
  /** Facts and decls handed over from the Source tab. */
  sourced: null as { facts: FactTriple[]; decls: Record<string, number> } | null,
  result: null as EvalResponse | null,
  lastFacts: [] as FactTriple[],
  selected: null as DerivedFact | null,
  diags: [] as { target: "rules" | "program"; d: Diagnostic }[],
  score: null as ScoreResponse | null,
  busy: "",
  expects: [] as ExpectResult[],
  under: "inspect" as "inspect" | "proof",
  // source tab
  tab: "rules" as "rules" | "source",
  spec: specTemplate(),
  check: null as SourceCheckResponse | null,
  op: "",
  values: {} as Record<string, string>,
  send: null as SendResponse | ProjectResponse | null,
  pasteText: "",
  facts: "",
  highlight: "",
  collection: [] as SavedRequest[],
  registered: [] as string[],
};

// ---- layout (built once; the editable boxes persist across renders) -------------------

function button(label: string, cls: string | undefined, onclick: () => void): HTMLButtonElement {
  const b = el("button", cls, label);
  b.onclick = onclick;
  return b;
}

function textarea(cls: string, value: string, rows: number, oninput: (v: string) => void): HTMLTextAreaElement {
  const t = el("textarea", `rbox ${cls}`);
  t.value = value;
  t.rows = rows;
  t.spellcheck = false;
  t.oninput = () => oninput(t.value);
  return t;
}

const topbar = el("div", "topbar");
const tabRules = button("Rules", undefined, () => switchTab("rules"));
const tabSource = button("Source", undefined, () => switchTab("source"));
const busyPill = el("span", "label");
topbar.append(el("h1", "title", "rules workbench"), tabRules, tabSource, el("div", "spacer"), busyPill);
const errorBox = el("div", "rules-error");
const rulesPage = el("div", "page rules");
const sourcePage = el("div", "page rules");
app.replaceChildren(topbar, errorBox, rulesPage, sourcePage);

// Rules tab
const programSel = el("select");
const modeSel = el("select");
for (const [v, label] of [
  ["core", "embedded program"],
  ["editor", "edit here"],
  ["file", "use workspace file"],
] as const) {
  const o = el("option", undefined, label);
  o.value = v;
  modeSel.append(o);
}
const programBox = textarea("program", "", 14, (v) => (S.edited = v));
const rulesBox = textarea("extra", "", 5, (v) => (S.rules = v));
rulesBox.placeholder = "# extra rule name\nhead(X) :- body(X).";
const factTabs = el("div", "tabs");
const factPane = el("div", "fact-pane");
const handBox = textarea("facts", 'direct_parent("sub", "mid").  # S1 gleif_parent(sub)\ndirect_parent("mid", "top").\n# expect owned_by("sub", "top")', 6, () => undefined);
const refInput = el("input", "rinput");
const corpusSel = el("select");
for (const c of ["claims", "research-graph", "joern", "congress"]) {
  const o = el("option", undefined, c);
  o.value = c;
  corpusSel.append(o);
}
const sampleInput = el("input", "rinput short");
sampleInput.type = "number";
sampleInput.min = "0";
sampleInput.placeholder = "sample";
const resultsBox = el("div", "results");
const proofBox = el("div", "proof");
const inspectBox = el("div", "inspect");
const diagBox = el("div", "diags");
const scoreBox = el("div", "score");
const statusBar = el("div", "statusbar mono");
/** The tinted lines behind the hand box: one div per line, synced to its scroll. */
const handBack = el("pre", "hl-back rbox facts");
const handWrap = el("div", "hl-wrap");
handWrap.append(handBack, handBox);
handBox.classList.add("hl-front");
handBox.rows = 18;
handBox.onscroll = () => {
  handBack.scrollTop = handBox.scrollTop;
  handBack.scrollLeft = handBox.scrollLeft;
};
handBox.oninput = () => renderHandBack();
/** Loaded or sourced facts, one tinted line each (read-only). */
const loadedList = el("pre", "hl-list rbox facts");

function buildRules(): void {
  const head = el("div", "toolbar");
  const runBtn = button("Run", "primary run", run);
  runBtn.title = "Ctrl+Enter";
  const more = el("details", "more");
  more.append(el("summary", undefined, "more"));
  const menu = el("div", "menu");
  menu.append(
    button("Check", undefined, () => check()),
    button("Score (claims dev)", undefined, score),
    button("Propose", undefined, propose),
    button("Copy as Go test", undefined, () => exportRun("copyGoTest")),
    button("Export fixture", undefined, () => exportRun("exportFixture")),
  );
  more.append(menu);
  menu.onclick = () => more.removeAttribute("open");
  head.append(programSel, modeSel, el("div", "spacer"), runBtn, el("span", "dim key", "Ctrl+Enter"), more);
  programSel.onchange = () => {
    S.program = programSel.value as RuleProgram;
    S.edited = sourceOf(S.program);
    programBox.value = S.edited;
    S.diags = [];
    renderDiags();
    renderInspect();
  };
  modeSel.onchange = () => {
    S.useFile = modeSel.value === "file";
    programBox.readOnly = modeSel.value !== "editor";
    if (modeSel.value === "file") vscode.postMessage({ type: "workspaceFile", program: S.program });
    if (modeSel.value === "core") programBox.value = sourceOf(S.program);
  };
  programBox.readOnly = true;
  programBox.rows = 12;
  rulesBox.rows = 6;
  for (const t of ["hand", "ticket", "thread", "rid", "corpus"] as FactTab[]) {
    const b = button(t, "tab", () => {
      S.factTab = t;
      renderFactPane();
    });
    b.dataset["tab"] = t;
    factTabs.append(b);
  }
  refInput.oninput = () => (S.ref = refInput.value.trim());
  corpusSel.onchange = () => (S.corpus = corpusSel.value as typeof S.corpus);
  sampleInput.oninput = () => (S.sample = Math.max(0, Number(sampleInput.value) || 0));

  const left = el("div", "pane left");
  const leftHead = el("div", "pane-head");
  leftHead.append(el("span", "pane-title", "rules"), el("span", "dim", "program, then the extra rules a run adds"));
  const underTabs = el("div", "tabs under-tabs");
  for (const [t, label] of [
    ["inspect", "inspect rules"],
    ["proof", "proof"],
  ] as const) {
    const b = button(label, "tab", () => {
      S.under = t;
      renderUnder();
    });
    b.dataset["tab"] = t;
    underTabs.append(b);
  }
  const under = el("div", "under");
  under.append(underTabs, inspectBox, proofBox);
  left.append(leftHead, programBox, rulesBox, diagBox, under);

  const right = el("div", "pane right");
  const rightHead = el("div", "pane-head");
  rightHead.append(el("span", "pane-title", "facts"), factTabs);
  right.append(rightHead, factPane);

  const split = el("div", "split");
  split.append(left, right);
  rulesPage.append(head, split, resultsBox, scoreBox, statusBar);
  rulesPage.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      run();
    }
  });
  renderUnder();
  renderStatus();
}

/** Which of inspect / proof shows under the rule editor. */
function renderUnder(): void {
  const tabs = rulesPage.querySelector(".under-tabs");
  if (tabs) for (const b of Array.from(tabs.children) as HTMLElement[]) b.classList.toggle("on", b.dataset["tab"] === S.under);
  inspectBox.hidden = S.under !== "inspect";
  proofBox.hidden = S.under !== "proof";
}

function sourceOf(p: RuleProgram): string {
  return S.programs?.programs.find((x) => x.name === p)?.source ?? "";
}

function renderFactPane(): void {
  for (const b of Array.from(factTabs.children) as HTMLElement[]) b.classList.toggle("on", b.dataset["tab"] === S.factTab);
  factPane.replaceChildren();
  if (S.sourced) {
    const row = el("div", "row-actions");
    row.append(el("span", "badge proved", `${S.sourced.facts.length} facts from the Source tab`), button("Drop", undefined, () => {
      S.sourced = null;
      renderFactPane();
    }));
    factPane.append(row);
  }
  if (S.factTab === "hand") {
    factPane.append(handWrap, el("div", "dim hint", 'One fact per line: pred(a, "b", 3).  # source  —  then what the run must derive: # expect head(a, c)   # expect not head(c, a)'));
    renderHandBack();
    return;
  }
  const row = el("div", "row-actions");
  if (S.factTab === "corpus") {
    refInput.placeholder = "subject id (or leave empty and set a sample)";
    row.append(corpusSel, refInput, sampleInput);
  } else {
    refInput.placeholder = S.factTab === "ticket" ? "TKT-0017" : S.factTab === "thread" ? "Discord thread id" : "request id (hex)";
    row.append(refInput);
  }
  refInput.value = S.ref;
  row.append(button("Load facts", undefined, loadFacts));
  factPane.append(row);
  if (S.loaded) {
    const l = S.loaded;
    const q = Object.entries(l.quarantined);
    factPane.append(el("div", "dim", `${l.count} facts from ${l.ref.kind} ${l.ref.value}${l.truncated ? " (truncated)" : ""}${q.length ? ` · quarantined ${q.map(([p, n]) => `${p}×${n}`).join(", ")}` : ""}`));
    factPane.append(loadedList);
    renderLoadedList();
  }
}

/** Rule name -> hue, for the fact tints and the inspect strip, from the last run. */
function hues(): Map<string, number> {
  return ruleHues(S.result ? S.result.derived.map((d) => d.rule) : []);
}

/** A tinted fact line: its text, the rules it fed, and an expectation's verdict. */
function tintedLine(text: string, fed: Set<string> | undefined, hue: Map<string, number>, expect?: ExpectResult): HTMLElement {
  const div = el("div", "hl-line");
  if (fed?.size) {
    const first = Array.from(fed)[0] as string;
    div.classList.add("fed");
    div.style.setProperty("--hue", String(hue.get(first) ?? 200));
    div.title = `fed ${Array.from(fed).join(", ")}`;
  }
  div.append(el("span", "hl-text", text));
  if (fed?.size) div.append(el("span", "hl-rule", Array.from(fed).join(", ")));
  if (expect) {
    div.classList.add(expect.met ? "met" : "unmet");
    div.append(el("span", "hl-rule", expect.met ? "✓" : "✗ " + (expect.negated ? "derived" : "not derived")));
  }
  return div;
}

function renderHandBack(): void {
  handBack.replaceChildren();
  const parsed = parseFactLines(handBox.value);
  const fed = S.result ? premiseRules(S.result.derived) : new Map<string, Set<string>>();
  const hue = hues();
  const expects = new Map(S.expects.map((e) => [e.line, e]));
  const lines = handBox.value.split(/\r?\n/);
  for (const l of parsed.lines) {
    const text = lines[l.line - 1] ?? "";
    const key = l.fact ? factKey(l.fact[0], l.fact[1]) : "";
    handBack.append(tintedLine(text, key ? fed.get(key) : undefined, hue, expects.get(l.line)));
  }
  for (const e of parsed.errors) {
    const node = handBack.children[e.line - 1];
    if (node) node.classList.add("bad");
  }
}

function renderLoadedList(): void {
  loadedList.replaceChildren();
  const facts = S.sourced?.facts ?? S.loaded?.facts ?? [];
  const fed = S.result ? premiseRules(S.result.derived) : new Map<string, Set<string>>();
  const hue = hues();
  const shown = facts.slice(0, 400);
  for (const [p, a, src] of shown) loadedList.append(tintedLine(`${factLabel(p, a)}.${src ? `  # ${src}` : ""}`, fed.get(factKey(p, a)), hue));
  if (facts.length > shown.length) loadedList.append(el("div", "hl-line dim", `… ${facts.length - shown.length} more`));
}

function source(): FactSource | null {
  if (S.factTab === "hand") return null;
  if (S.factTab === "corpus") return S.ref ? { corpus: S.corpus, subject: S.ref } : { corpus: S.corpus, sample: S.sample || 20 };
  if (!S.ref) return null;
  return S.factTab === "ticket" ? { ticket: S.ref } : S.factTab === "thread" ? { thread: S.ref } : { rid: S.ref };
}

function loadFacts(): void {
  const src = source();
  if (!src) return showError("facts", "enter a reference first");
  vscode.postMessage({ type: "facts", source: src });
}

function common(): { program: RuleProgram; useFile: boolean; programText?: string; rules: string } {
  return { program: S.program, useFile: S.useFile, programText: modeSel.value === "editor" ? S.edited : undefined, rules: S.rules };
}

/** The facts the run uses: Source-tab facts, else loaded facts, else the hand box. */
function runFacts(): { facts?: FactTriple[]; source?: FactSource; decls?: Record<string, number> } | null {
  if (S.sourced) return { facts: S.sourced.facts, decls: S.sourced.decls };
  if (S.factTab !== "hand") {
    if (S.loaded) return { facts: S.loaded.facts, decls: Object.keys(S.loaded.decls).length ? S.loaded.decls : undefined };
    const src = source();
    return src ? { source: src } : null;
  }
  const parsed = parseFactLines(handBox.value);
  if (parsed.errors.length) {
    showError("facts", parsed.errors.map((e) => `line ${e.line}: ${e.message}`).join("; "));
    return null;
  }
  return { facts: parsed.lines.flatMap((l) => (l.fact ? [l.fact] : [])) };
}

function run(): void {
  const f = runFacts();
  if (!f) return;
  S.lastFacts = f.facts ?? [];
  vscode.postMessage({ type: "run", ...common(), ...f });
}

function check(): void {
  vscode.postMessage({ type: "check", ...common(), target: S.rules.trim() ? "rules" : "program" });
}

function score(): void {
  vscode.postMessage({ type: "score", ...common() });
}

function propose(): void {
  if (!S.rules.trim()) return showError("propose", "write the rule in the extra-rules box first");
  vscode.postMessage({ type: "propose", rule: S.rules.trim() });
}

function exportRun(type: "copyGoTest" | "exportFixture"): void {
  if (!S.result) return showError(type, "run first: the fixture expects what the run derived");
  const name = (S.rules.match(/^#\s*(.+)$/m)?.[1] ?? `${S.program}_fixture`).trim();
  const fixture = fixtureFrom({
    program: S.program,
    facts: S.lastFacts,
    rules: S.rules,
    programText: modeSel.value === "editor" && S.edited !== sourceOf(S.program) ? S.edited : undefined,
    derived: S.result.derived,
    diff: S.result.diff,
    ...(S.expects.length
      ? {
          expect: S.expects.filter((e) => !e.negated).map((e) => e.pair),
          forbid: S.expects.filter((e) => e.negated).map((e) => e.pair),
        }
      : {}),
  });
  vscode.postMessage({ type, name, fixture });
}

// ---- results --------------------------------------------------------------------------

function renderResult(): void {
  resultsBox.replaceChildren();
  const r = S.result;
  if (!r) return;
  const added = new Set((r.diff?.added ?? []).map(([p, a]) => JSON.stringify([p, a])));
  const hue = hues();
  resultsBox.append(el("h2", "section", `derived${r.override ? " · override" : ""}`));
  if (r.diff && Object.keys(r.diff.by_rule).length) {
    const row = el("div", "meta-row");
    for (const [rule, n] of Object.entries(r.diff.by_rule)) row.append(el("span", "badge", `${rule}: +${n.added} −${n.removed}`));
    resultsBox.append(row);
  }
  const table = el("table", "grid");
  const head = el("tr");
  for (const h of ["fact", "rule", "origin", "vs core"]) head.append(el("th", undefined, h));
  const thead = el("thead");
  thead.append(head);
  const body = el("tbody");
  for (const d of r.derived) {
    const tr = el("tr", `clickable${S.selected === d ? " sel" : ""}`);
    const isNew = added.has(JSON.stringify([d.p, d.a]));
    const badge = el("td");
    if (isNew) badge.append(el("span", "badge proved", "added"));
    const ruleCell = el("td", undefined, d.rule);
    ruleCell.style.setProperty("--hue", String(hue.get(d.rule) ?? 200));
    ruleCell.classList.add("rule-cell");
    tr.append(el("td", "mono", factLabel(d.p, d.a)), ruleCell, el("td", `mono origin-${d.origin}`, d.origin), badge);
    tr.onclick = () => {
      S.selected = d;
      S.under = "proof";
      renderResult();
      renderProof();
      renderUnder();
    };
    body.append(tr);
  }
  for (const [p, a] of r.diff?.removed ?? []) {
    const tr = el("tr", "removed");
    const badge = el("td");
    badge.append(el("span", "badge contradicted", "removed"));
    tr.append(el("td", "mono", factLabel(p, a)), el("td", "dim", "(core only)"), el("td"), badge);
    body.append(tr);
  }
  table.append(thead, body);
  resultsBox.append(table);
  const fired = Object.entries(r.rules_fired);
  if (fired.length) resultsBox.append(el("div", "dim", `rules fired: ${fired.map(([k, n]) => `${k} ×${n}`).join(" · ")}`));
}

function proofNode(n: ProofNode): HTMLElement {
  const li = el("li");
  const line = el("div", "proof-line");
  line.append(el("span", "mono", factLabel(n.fact[0], n.fact[1])));
  if (n.rule) {
    const rule = el("span", "badge link", n.rule);
    const info = ruleInfo(n.rule);
    if (info?.line) {
      rule.title = `${info.origin} · line ${info.line}`;
      rule.onclick = () => vscode.postMessage({ type: "openSource", program: S.program, line: info.line });
    }
    line.append(rule);
  } else line.append(el("span", "dim", n.src ? `← ${n.src}` : "← given"));
  if (n.repeat) line.append(el("span", "dim", "(shown above)"));
  li.append(line);
  if (n.children.length || n.absent.length) {
    const ul = el("ul");
    for (const c of n.children) ul.append(proofNode(c));
    for (const [p, a] of n.absent) ul.append(el("li", "absent mono", `not ${factLabel(p, a)}`));
    li.append(ul);
  }
  return li;
}

function ruleInfo(name: string): { line: number; origin: string } | undefined {
  return S.programs?.programs.find((p) => p.name === S.program)?.rules.find((r) => r.name === name);
}

function renderProof(): void {
  proofBox.replaceChildren();
  if (!S.result || !S.selected) return void proofBox.append(el("div", "dim hint", "Click a derived fact to unfold how it was derived."));
  const ul = el("ul", "proof-tree");
  ul.append(proofNode(proofTree(S.result.derived, [S.selected.p, S.selected.a])));
  proofBox.append(ul);
}

/** Each rule of the program (and the extra rules the check reported) with how often it
 * fired and how many facts each body predicate had: a zero is the clause that kept it silent. */
function renderInspect(): void {
  inspectBox.replaceChildren();
  const prog = S.programs?.programs.find((p) => p.name === S.program);
  if (!prog) return;
  const r = S.result;
  const rows = inspectRules(prog.rules, S.lastFacts, r?.derived ?? [], r?.rules_fired ?? {});
  const hue = hues();
  const list = el("div", "inspect-list");
  // Fired rules first; a silent rule stays listed, since its zero atom is the answer to
  // "why did my expectation fail".
  rows.sort((a, b) => Number(Boolean(b.fired)) - Number(Boolean(a.fired)));
  for (const x of rows) {
    const row = el("div", `inspect-rule${x.fired ? " fired" : r ? " silent" : ""}`);
    row.style.setProperty("--hue", String(hue.get(x.name) ?? 200));
    const name = el("span", "inspect-name link", x.name);
    if (x.line) name.onclick = () => vscode.postMessage({ type: "openSource", program: S.program, line: x.line });
    row.append(name, el("span", "mono dim", r ? (x.fired ? `fired ×${x.fired}` : "silent") : ""));
    const atoms = el("div", "inspect-atoms mono");
    for (const a of x.atoms) atoms.append(el("span", `atom${r && !a.count ? " zero" : ""}`, `${a.pred} ${r ? a.count : ""}`.trim()));
    row.append(atoms);
    list.append(row);
  }
  if (!list.children.length) list.append(el("div", "dim hint", "No rule touched these facts."));
  inspectBox.append(list);
}

/** Semgrep's bottom line: what the run derived, how it compares to the core, how long it
 * took, and whether the expectations written in the facts box hold. */
function renderStatus(): void {
  statusBar.replaceChildren();
  const r = S.result;
  if (!r) return void statusBar.append(el("span", "dim", "Run to derive facts from the rules over the facts on the right."));
  const parts = [
    `${r.derived.length}${r.truncated ? "+" : ""} derived`,
    r.diff ? `+${r.diff.added.length} −${r.diff.removed.length} vs core` : "no baseline",
    `${r.facts_used} facts`,
    fmtMs(r.timing.candidate_ms),
  ];
  statusBar.append(el("span", undefined, parts.join(" · ")), el("span", "spacer"));
  if (S.expects.length) {
    const met = S.expects.filter((e) => e.met).length;
    const ok = met === S.expects.length;
    statusBar.append(el("span", `expect ${ok ? "ok" : "fail"}`, `${met} of ${S.expects.length} expectations met ${ok ? "✓" : "✗"}`));
  } else statusBar.append(el("span", "dim", "no expectations written"));
}

function renderDiags(): void {
  diagBox.replaceChildren();
  if (!S.diags.length) return;
  diagBox.append(el("h2", "section", "diagnostics"));
  for (const { target, d } of S.diags) {
    const row = el("div", `diag ${d.severity}`);
    row.append(el("span", "mono", `${target}:${d.line}:${d.col}`), el("span", "badge", d.source), el("span", undefined, d.message));
    if (target === "program") {
      row.classList.add("clickable");
      row.onclick = () => vscode.postMessage({ type: "openSource", program: S.program, line: d.line });
    }
    diagBox.append(row);
  }
}

function renderScore(): void {
  scoreBox.replaceChildren();
  const s = S.score;
  if (!s) return;
  scoreBox.append(el("h2", "section", `claims dev split · ${s.n} subjects`));
  const verdicts = Array.from(new Set([s.confusion.baseline, s.confusion.candidate].flatMap((c) => Object.values(c).flatMap((row) => Object.keys(row))))).sort();
  for (const which of ["baseline", "candidate"] as const) {
    const c = s.confusion[which];
    const table = el("table", "grid confusion");
    const head = el("tr");
    head.append(el("th", undefined, `${which}: truth ↓ / verdict →`));
    for (const v of verdicts) head.append(el("th", undefined, v));
    table.append(head);
    for (const [truth, row] of Object.entries(c)) {
      const tr = el("tr");
      tr.append(el("td", `mono v-${truth}`, truth));
      for (const v of verdicts) tr.append(el("td", `mono${v === truth ? " diag-cell" : ""}`, String(row[v] ?? 0)));
      table.append(tr);
    }
    scoreBox.append(table);
  }
  if (s.changed.length) {
    const table = el("table", "grid");
    const head = el("tr");
    for (const h of ["subject", "claim", "truth", "before", "after"]) head.append(el("th", undefined, h));
    table.append(head);
    for (const ch of s.changed) {
      const tr = el("tr");
      tr.title = ch.text;
      tr.append(el("td", "mono dim", ch.subject), el("td", "mono", factLabel(ch.claim.predicate, ch.claim.args)), el("td", `mono v-${ch.truth}`, ch.truth), el("td", `mono v-${ch.before}`, ch.before), el("td", `mono v-${ch.after}`, ch.after));
      table.append(tr);
    }
    scoreBox.append(table);
  } else scoreBox.append(el("p", "dim", "No verdict changed."));
}

// ---- Source tab -----------------------------------------------------------------------

const specBox = textarea("spec", S.spec, 18, (v) => {
  S.spec = v;
  scheduleSpecCheck();
});
const specDiag = el("div", "diags");
const opSel = el("select");
const form = el("div", "param-form");
const sendBar = el("div", "row-actions");
const pasteBox = textarea("paste", "", 4, (v) => (S.pasteText = v));
pasteBox.placeholder = "Paste a JSON or CSV response body to project without a request";
const responseBox = el("div", "response");
const factsYamlBox = textarea("facts-yaml", "", 10, (v) => {
  S.facts = v;
  scheduleProject();
});
const kindRow = el("div", "row-actions");
const projectionBox = el("div", "projection");
const collectionBox = el("div", "collection");

let specTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleSpecCheck(): void {
  if (specTimer) clearTimeout(specTimer);
  specTimer = setTimeout(() => vscode.postMessage({ type: "sourceCheck", spec_yaml: S.spec }), 600);
}

let projectTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleProject(): void {
  if (projectTimer) clearTimeout(projectTimer);
  projectTimer = setTimeout(project, 500);
}

/** The text the projection runs over: the last response body, else the paste box. */
function bodyText(): string {
  const s = S.send as SendResponse | null;
  return s && "raw" in s && s.raw ? s.raw.text : S.pasteText;
}

function project(): void {
  if (!S.op) return;
  let spec = S.spec;
  try {
    parseFactsYaml(S.facts); // a local read first: an unreadable block is reported here
    spec = replaceFactsBlock(S.spec, S.op, S.facts);
  } catch (err) {
    return renderProjectionError(err instanceof Error ? err.message : String(err));
  }
  const op = operationBlock(spec, S.op);
  const text = bodyText();
  if (!op || !text.trim()) return;
  vscode.postMessage({ type: "sourceProject", operation_yaml: op, text, format: S.check?.spec?.operations[S.op]?.response?.format });
}

function buildSource(): void {
  const head = el("div", "row-actions");
  head.append(
    button("Seed from workspace…", undefined, () => vscode.postMessage({ type: "seedSpec" })),
    button("New draft", undefined, () => {
      S.spec = specTemplate();
      specBox.value = S.spec;
      scheduleSpecCheck();
    }),
    button("Check", undefined, () => vscode.postMessage({ type: "sourceCheck", spec_yaml: S.spec })),
    button("Save as source spec…", undefined, () => vscode.postMessage({ type: "saveSpec", spec_yaml: S.spec })),
  );
  opSel.onchange = () => selectOp(opSel.value);
  sendBar.append(
    button("Send", "primary", send),
    button("Paste → project", undefined, () => {
      S.send = null;
      project();
    }),
    button("Save request", undefined, saveRequest),
  );
  const projActions = el("div", "row-actions");
  projActions.append(
    button("Write facts block into spec", undefined, () => {
      try {
        parseFactsYaml(S.facts);
        S.spec = replaceFactsBlock(S.spec, S.op, S.facts);
        specBox.value = S.spec;
        scheduleSpecCheck();
      } catch (err) {
        renderProjectionError(err instanceof Error ? err.message : String(err));
      }
    }),
    button("Use as facts", "primary", useAsFacts),
  );
  sourcePage.append(
    head,
    specBox,
    specDiag,
    el("h2", "section", "request"),
    (() => {
      const r = el("div", "row-actions");
      r.append(el("span", "label", "operation"), opSel);
      return r;
    })(),
    form,
    sendBar,
    pasteBox,
    responseBox,
    el("h2", "section", "projection · facts block"),
    factsYamlBox,
    kindRow,
    projActions,
    projectionBox,
    el("h2", "section", "collection"),
    collectionBox,
  );
}

function renderSpecCheck(): void {
  specDiag.replaceChildren();
  const c = S.check;
  if (!c) return;
  if (c.ok) specDiag.append(el("div", "diag info", `valid · ${c.spec ? Object.keys(c.spec.operations).length : 0} operations`));
  for (const d of c.diagnostics) {
    const row = el("div", `diag ${d.severity}`);
    row.append(el("span", "mono", `${d.line}:${d.col}`), el("span", "badge", d.path || d.source), el("span", undefined, d.message));
    row.classList.add("clickable");
    row.onclick = () => focusLine(specBox, d.line);
    specDiag.append(row);
  }
  const secret = specSecret(S.spec) ?? c.secret?.name;
  if (secret) specDiag.append(el("div", "dim", `auth reads $${secret}${c.secret && !c.secret.set ? " — not set on the bot" : ""}; add it to .env.example when you save the spec.`));
  const ops = c.spec ? Object.keys(c.spec.operations) : [];
  opSel.replaceChildren(...ops.map((o) => Object.assign(el("option", undefined, o), { value: o })));
  if (ops.length) selectOp(ops.includes(S.op) ? S.op : (ops[0] as string), false);
}

function focusLine(box: HTMLTextAreaElement, line: number): void {
  const lines = box.value.split("\n");
  const start = lines.slice(0, Math.max(0, line - 1)).reduce((n, l) => n + l.length + 1, 0);
  box.focus();
  box.setSelectionRange(start, start + (lines[line - 1]?.length ?? 0));
}

let fields: FormField[] = [];
function selectOp(op: string, resetFacts = true): void {
  const changed = op !== S.op;
  S.op = op;
  opSel.value = op;
  const info = S.check?.spec?.operations[op];
  fields = info ? paramsForm(info) : [];
  form.replaceChildren();
  if (info?.description) form.append(el("div", "dim", info.description));
  for (const f of fields) {
    const row = el("label", "param");
    row.append(el("span", `mono${f.required ? " req" : ""}`, `${f.name}${f.required ? " *" : ""}`));
    let input: HTMLInputElement | HTMLSelectElement;
    if (f.input === "select" || f.input === "checkbox") {
      const sel = el("select");
      const opts = f.input === "checkbox" ? ["", "true", "false"] : ["", ...f.options];
      for (const o of opts) sel.append(Object.assign(el("option", undefined, o || "—"), { value: o }));
      input = sel;
    } else {
      const inp = el("input", "rinput");
      inp.type = f.input === "number" ? "number" : "text";
      if (f.pattern) inp.placeholder = f.pattern;
      input = inp;
    }
    input.value = S.values[f.name] ?? f.initial;
    S.values[f.name] = input.value;
    input.oninput = input.onchange = () => (S.values[f.name] = input.value);
    row.append(input, el("span", "dim", `${f.type}${f.where === "path" ? " · path" : ""}${f.description ? ` — ${f.description}` : ""}`));
    form.append(row);
  }
  if (changed || resetFacts) {
    S.facts = factsBlock(S.spec, op);
    factsYamlBox.value = S.facts;
  }
  renderKinds();
}

function renderKinds(): void {
  kindRow.replaceChildren();
  const vocab = S.programs?.vocabulary ?? {};
  const sel = el("select");
  sel.append(Object.assign(el("option", undefined, "insert a vocabulary predicate…"), { value: "" }));
  for (const p of Object.keys(vocab).sort()) sel.append(Object.assign(el("option", undefined, `${p}(${vocab[p]?.args.join(", ")})`), { value: p }));
  sel.onchange = () => {
    const p = sel.value;
    const v = vocab[p];
    if (!v) return;
    const kinds = (S.programs?.arg_kind[p] ?? "").split(",").map((k) => k.trim());
    const lines = [`${p}:`, `  args: {${v.args.map((a) => `${a}: ${a}`).join(", ")}}`];
    if (kinds.some(Boolean)) lines.push(`  kinds: {${v.args.map((a, i) => `${a}: ${kinds[i] || "text"}`).join(", ")}}`);
    S.facts = (S.facts.trimEnd() ? S.facts.trimEnd() + "\n" : "") + lines.join("\n") + "\n";
    factsYamlBox.value = S.facts;
    sel.value = "";
    scheduleProject();
  };
  kindRow.append(sel, el("span", "dim", "args map argument → column; core predicates keep the core's meaning and kinds"));
}

function send(): void {
  if (!S.op) return showError("send", "check the spec first: the operations come from the bot's validation");
  const { params, errors } = readParams(fields, S.values);
  const bad = Object.entries(errors);
  if (bad.length) return showError("send", bad.map(([k, v]) => `${k}: ${v}`).join("; "));
  try {
    const spec = S.facts.trim() ? replaceFactsBlock(S.spec, S.op, S.facts) : S.spec;
    vscode.postMessage({ type: "sourceSend", spec_yaml: spec, operation: S.op, params });
  } catch (err) {
    showError("send", err instanceof Error ? err.message : String(err));
  }
}

function saveRequest(): void {
  if (!S.op) return showError("save", "pick an operation first");
  const { params } = readParams(fields, S.values);
  const name = `${S.check?.spec?.id ?? "draft"}.${S.op}${Object.keys(params).length ? ` ${Object.values(params).join(" ")}` : ""}`.slice(0, 120);
  vscode.postMessage({ type: "saveRequest", request: { name, spec_yaml: S.spec, operation: S.op, params, saved: new Date().toISOString() } });
}

function jsonTree(v: unknown, key: string, depth: number): HTMLElement {
  if (v === null || typeof v !== "object") {
    const line = el("div", "jt-leaf mono");
    line.append(el("span", "jt-key", key ? `${key}: ` : ""), el("span", `jt-${v === null ? "null" : typeof v}`, JSON.stringify(v)));
    return line;
  }
  const entries = Array.isArray(v) ? v.map((x, i) => [String(i), x] as const) : Object.entries(v as Record<string, unknown>);
  const box = el("details", "jt");
  box.open = depth < 2;
  box.append(el("summary", "mono", `${key ? `${key}: ` : ""}${Array.isArray(v) ? `[${entries.length}]` : `{${entries.length}}`}`));
  // Long arrays: the first 100 children only; the rows table holds the rest.
  for (const [k, x] of entries.slice(0, 100)) box.append(jsonTree(x, k, depth + 1));
  if (entries.length > 100) box.append(el("div", "dim", `… ${entries.length - 100} more`));
  return box;
}

function renderResponse(): void {
  responseBox.replaceChildren();
  const r = S.send;
  if (!r) return;
  if ("shown_url" in r) {
    const row = el("div", "meta-row");
    row.append(el("span", `badge ${r.status >= 400 ? "contradicted" : "proved"}`, String(r.status)), el("span", "mono", r.shown_url), el("span", "dim", fmtMs(r.elapsed_ms)), el("span", "dim", r.raw.content_type));
    if (r.raw.truncated) row.append(el("span", "badge unsupported", "body truncated"));
    responseBox.append(row);
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(r.raw.text);
    } catch {
      parsed = null;
    }
    responseBox.append(parsed !== null ? jsonTree(parsed, "", 0) : el("pre", "code", r.raw.text.slice(0, 20_000)));
  }
  for (const w of r.warnings) responseBox.append(el("div", "diag warning", w));
  responseBox.append(el("div", "dim", `${r.rows_seen} rows · showing ${r.rows.length}`));
  const table = el("table", "grid rows");
  const head = el("tr");
  for (const c of r.columns) head.append(el("th", c === S.highlight ? "hl" : undefined, c));
  table.append(head);
  for (const row of r.rows.slice(0, 200)) {
    const tr = el("tr");
    for (const c of r.columns) {
      const v = row[c];
      tr.append(el("td", `mono${c === S.highlight ? " hl" : ""}`, v === undefined || v === null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v)));
    }
    table.append(tr);
  }
  responseBox.append(table);
}

function renderProjection(): void {
  projectionBox.replaceChildren();
  const r = S.send;
  if (!r) return;
  projectionBox.append(el("div", "dim", `${r.facts.length} facts · ${r.dropped.length} dropped · decls ${Object.entries(r.decls).map(([p, n]) => `${p}/${n}`).join(", ") || "—"}`));
  if (r.facts.length) projectionBox.append(el("pre", "code facts-preview", factsToText(r.facts.slice(0, 100)) + (r.facts.length > 100 ? `\n… ${r.facts.length - 100} more` : "")));
  if (r.dropped.length) {
    const table = el("table", "grid");
    const head = el("tr");
    for (const h of ["row", "predicate", "reason"]) head.append(el("th", undefined, h));
    table.append(head);
    for (const d of r.dropped.slice(0, 200)) {
      const tr = el("tr", "clickable");
      tr.append(el("td", "mono", String(d.row)), el("td", "mono", d.pred), el("td", undefined, d.reason));
      tr.onclick = () => {
        S.highlight = d.column ?? "";
        renderResponse();
      };
      table.append(tr);
    }
    projectionBox.append(table);
  }
}

function renderProjectionError(msg: string): void {
  projectionBox.replaceChildren(el("div", "diag error", `facts block: ${msg}`));
}

function useAsFacts(): void {
  const r = S.send;
  if (!r?.facts.length) return showError("use", "no projected facts yet");
  const { decls, conflicts } = declsFrom(r.facts);
  if (conflicts.length) return showError("use", `predicates with two arities: ${conflicts.join(", ")}`);
  S.sourced = { facts: r.facts, decls: { ...decls, ...r.decls } };
  // Core predicates are declared by the program already: only draft predicates travel.
  const declared = S.programs?.programs.find((p) => p.name === S.program)?.declared ?? {};
  for (const p of Object.keys(S.sourced.decls)) if (p in declared || S.programs?.vocabulary[p]) delete S.sourced.decls[p];
  switchTab("rules");
  renderFactPane();
}

function renderCollection(): void {
  collectionBox.replaceChildren();
  if (S.registered.length) {
    collectionBox.append(el("div", "label", "registered with the running bot (not durable until the next image build)"));
    for (const id of S.registered) {
      const row = el("div", "saved");
      row.append(el("span", "mono", id), button("Unregister", "danger", () => vscode.postMessage({ type: "unregister", id })));
      collectionBox.append(row);
    }
  }
  if (!S.collection.length) return void collectionBox.append(el("p", "dim", "Saved requests appear here (kept in this workspace)."));
  for (const r of S.collection) {
    const row = el("div", "saved");
    row.append(
      button(r.name, "link-button", () => {
        S.spec = r.spec_yaml;
        specBox.value = S.spec;
        S.values = Object.fromEntries(Object.entries(r.params).map(([k, v]) => [k, String(v)]));
        S.op = r.operation;
        vscode.postMessage({ type: "sourceCheck", spec_yaml: S.spec });
      }),
      el("span", "dim", r.saved.slice(0, 16).replace("T", " ")),
      button("✕", "danger", () => vscode.postMessage({ type: "deleteRequest", name: r.name })),
    );
    collectionBox.append(row);
  }
}

// ---- wiring ---------------------------------------------------------------------------

function switchTab(t: "rules" | "source"): void {
  S.tab = t;
  rulesPage.hidden = t !== "rules";
  sourcePage.hidden = t !== "source";
  tabRules.classList.toggle("primary", t === "rules");
  tabSource.classList.toggle("primary", t === "source");
  if (t === "source" && !S.check) vscode.postMessage({ type: "sourceCheck", spec_yaml: S.spec });
}

function showError(what: string, message: string): void {
  S.busy = "";
  busyPill.textContent = "";
  errorBox.replaceChildren(el("div", "error-box", `${what}: ${message}`));
}

function clearError(): void {
  errorBox.replaceChildren();
  S.busy = "";
  busyPill.textContent = "";
}

function renderPrograms(): void {
  const p = S.programs;
  if (!p) return;
  programSel.replaceChildren(...p.programs.map((x) => Object.assign(el("option", undefined, `${x.name} · ${x.rules.length} rules`), { value: x.name })));
  programSel.value = S.program;
  if (modeSel.value === "core" || !S.edited) {
    S.edited = sourceOf(S.program);
    programBox.value = S.edited;
  }
  if (p.approved_rules.trim() && !S.rules.trim()) rulesBox.placeholder = `# approved rules run when this box is empty:\n${p.approved_rules.slice(0, 400)}`;
  renderKinds();
  renderInspect();
}

// A VS Code webview: only the extension host holds this window (CSP default-src 'none', no
// frames), and each message is read by type, never evaluated.
// nosemgrep: javascript.browser.security.insufficient-postmessage-origin-validation.insufficient-postmessage-origin-validation
window.addEventListener("message", (event: MessageEvent<Record<string, unknown>>) => {
  const d = event.data;
  switch (d["type"]) {
    case "programs":
      S.programs = d["programs"] as RulesPrograms;
      renderPrograms();
      return;
    case "preset": {
      // From the Rules view or a trace row: a program to edit, a page to show, a request
      // whose facts to load -- any combination.
      const program = d["program"];
      if (typeof program === "string" && ["research", "operational", "verdicts", "loop", "next", "runbooks"].includes(program)) {
        S.program = program as RuleProgram;
        S.edited = "";
        renderPrograms();
      }
      if (typeof d["rid"] === "string" && d["rid"]) {
        S.factTab = "rid";
        S.ref = String(d["rid"]);
        S.loaded = null;
        S.sourced = null;
        switchTab("rules");
        renderFactPane();
        vscode.postMessage({ type: "facts", source: { rid: S.ref } });
        return;
      }
      switchTab(d["tab"] === "source" ? "source" : "rules");
      return;
    }
    case "busy":
      S.busy = String(d["what"] ?? "");
      busyPill.textContent = `${S.busy}…`;
      return;
    case "error":
      return showError(String(d["what"] ?? "error"), String(d["message"] ?? "unknown error"));
    case "workspaceFile":
      clearError();
      programBox.value = String(d["text"] ?? "");
      return;
    case "factsResult":
      clearError();
      S.loaded = d["result"] as FactsResponse;
      renderFactPane();
      return;
    case "evalResult":
      clearError();
      S.result = d["result"] as EvalResponse;
      S.selected = null;
      if (!S.lastFacts.length && S.loaded) S.lastFacts = S.loaded.facts;
      S.expects = S.factTab === "hand" && !S.sourced ? checkExpectations(parseFactLines(handBox.value).lines, S.result.derived) : [];
      S.under = "inspect";
      renderResult();
      renderProof();
      renderInspect();
      renderUnder();
      renderStatus();
      if (S.factTab === "hand") renderHandBack();
      else renderLoadedList();
      return;
    case "checkResult": {
      clearError();
      const r = d["result"] as CheckResponse;
      const target = d["target"] === "program" ? "program" : "rules";
      S.diags = r.diagnostics.map((x) => ({ target, d: x }));
      if (r.ok && !r.diagnostics.length) S.diags = [{ target, d: { severity: "info", line: 1, col: 1, message: `ok · ${r.rules.length} rules`, source: "engine" } }];
      renderDiags();
      return;
    }
    case "scoreResult":
      clearError();
      S.score = d["result"] as ScoreResponse;
      renderScore();
      return;
    case "proposed":
      clearError();
      return;
    case "sourceCheckResult":
      clearError();
      S.check = d["result"] as SourceCheckResponse;
      renderSpecCheck();
      return;
    case "sendResult":
    case "projectResult":
      clearError();
      S.send = d["type"] === "projectResult" && S.send && "shown_url" in S.send ? { ...S.send, ...(d["result"] as ProjectResponse) } : (d["result"] as SendResponse | ProjectResponse);
      S.highlight = "";
      renderResponse();
      renderProjection();
      return;
    case "saveState": {
      const st = d["state"] as { step: string; id: string };
      busyPill.textContent = st.step === "registering" ? `registering ${st.id}…` : "";
      return;
    }
    case "registered": {
      const r = d["result"] as { id: string; status: string; note: string; tools: string[]; facts: string[] };
      specDiag.append(el("div", "diag info", `${r.id} ${r.status}: ${r.note} · tools ${r.tools.join(", ") || "—"} · facts ${r.facts.join(", ") || "—"}`));
      return;
    }
    case "specSeed":
      S.spec = String(d["spec_yaml"] ?? "");
      specBox.value = S.spec;
      S.op = "";
      vscode.postMessage({ type: "sourceCheck", spec_yaml: S.spec });
      return;
    case "collection":
      S.collection = (d["requests"] as SavedRequest[]) ?? [];
      S.registered = Array.isArray(d["registered"]) ? (d["registered"] as string[]) : [];
      renderCollection();
      return;
  }
});

buildRules();
buildSource();
renderFactPane();
switchTab("rules");
vscode.postMessage({ type: "load" });
