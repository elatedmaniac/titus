// Pure helpers behind the Rules panel: proof trees, derivation diffs, diagnostics, the
// hand-written fact syntax, and fixture / Go-test export. No `vscode` import, so vitest
// runs them directly (test/rules.test.ts).

import type { DerivedFact, Diagnostic, Diff, FactArg, FactPair, FactTriple, RuleFixture, RuleInfo, RuleProgram } from "../types";
import { PROGRAM_FILES } from "../types";

/** A stable identity for one fact: predicate plus typed arguments. */
export function factKey(p: string, a: readonly FactArg[]): string {
  return JSON.stringify([p, a]);
}

export function factLabel(p: string, a: readonly FactArg[]): string {
  return `${p}(${a.map((x) => (typeof x === "string" ? JSON.stringify(x) : String(x))).join(", ")})`;
}

export interface ProofNode {
  fact: FactPair;
  /** The rule that derived it; absent for a ground fact. */
  rule?: string;
  origin?: string;
  /** The recorded source of a ground fact ("S3 tool(args)"), "" for hand-written facts. */
  src?: string;
  children: ProofNode[];
  /** Negated premises: facts that were not on file when the rule fired. */
  absent: FactPair[];
  /** The fact already appears higher up this branch (a cycle); not unfolded again. */
  repeat?: boolean;
}

/**
 * Unfold `fact` into its derivation: each derived premise is looked up in `derived` and
 * expanded in turn; a premise not derived is a ground leaf with its source.
 */
export function proofTree(derived: readonly DerivedFact[], fact: FactPair, maxDepth = 32): ProofNode {
  const index = new Map(derived.map((d) => [factKey(d.p, d.a), d]));
  const visit = (f: FactPair, src: string | undefined, path: Set<string>, depth: number): ProofNode => {
    const k = factKey(f[0], f[1]);
    const d = index.get(k);
    if (!d) return { fact: f, src: src ?? "", children: [], absent: [] };
    if (path.has(k) || depth >= maxDepth) return { fact: f, rule: d.rule, origin: d.origin, children: [], absent: [], repeat: true };
    const next = new Set(path).add(k);
    return {
      fact: f,
      rule: d.rule,
      origin: d.origin,
      children: d.premises.map((p) => visit([p[0], p[1]], p[2], next, depth + 1)),
      absent: d.absent ?? [],
    };
  };
  return visit(fact, undefined, new Set(), 0);
}

/** What the candidate derives that the baseline does not, and the reverse, by rule. */
export function diffDerivations(base: readonly DerivedFact[], cand: readonly DerivedFact[]): Diff {
  const b = new Map(base.map((d) => [factKey(d.p, d.a), d]));
  const c = new Map(cand.map((d) => [factKey(d.p, d.a), d]));
  const diff: Diff = { added: [], removed: [], by_rule: {} };
  const bump = (rule: string, which: "added" | "removed") => {
    const r = (diff.by_rule[rule] ??= { added: 0, removed: 0 });
    r[which] += 1;
  };
  for (const [k, d] of c) {
    if (b.has(k)) continue;
    diff.added.push([d.p, d.a]);
    bump(d.rule, "added");
  }
  for (const [k, d] of b) {
    if (c.has(k)) continue;
    diff.removed.push([d.p, d.a]);
    bump(d.rule, "removed");
  }
  return diff;
}

/** A diagnostic in VS Code's shape without importing `vscode`: 0-based range, severity 0 error / 1 warning / 2 information. */
export interface PlainDiagnostic {
  range: { start: { line: number; character: number }; end: { line: number; character: number } };
  severity: 0 | 1 | 2;
  message: string;
  source: string;
}

/** Server diagnostics (1-based line/col) to editor ranges, clamped to the document's lines. */
export function diagnosticsToVscode(diags: readonly Diagnostic[], lines: readonly string[]): PlainDiagnostic[] {
  return diags.map((d) => {
    const line = Math.min(Math.max(0, (d.line || 1) - 1), Math.max(0, lines.length - 1));
    const text = lines[line] ?? "";
    const start = Math.min(Math.max(0, (d.col || 1) - 1), text.length);
    // Underline from the column to the end of the line (the whole clause when col is 1).
    const end = Math.max(start + 1, text.length);
    return {
      range: { start: { line, character: start }, end: { line, character: end } },
      severity: d.severity === "error" ? 0 : d.severity === "warning" ? 1 : 2,
      message: d.message,
      source: `mangle ${d.source}`,
    };
  });
}

export interface ParseError {
  line: number;
  message: string;
}

const PRED = /^([a-z_][A-Za-z0-9_]*)\s*\((.*)\)\s*\.?$/;

function splitArgs(s: string): string[] | null {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i] as string;
    if (quoted) {
      cur += ch;
      if (ch === "\\" && i + 1 < s.length) cur += s[++i];
      else if (ch === '"') quoted = false;
    } else if (ch === '"') {
      quoted = true;
      cur += ch;
    } else if (ch === ",") {
      out.push(cur.trim());
      cur = "";
    } else cur += ch;
  }
  if (quoted) return null;
  if (cur.trim() || out.length) out.push(cur.trim());
  return out;
}

function parseArg(raw: string): FactArg | undefined {
  if (raw.startsWith('"')) {
    try {
      const v: unknown = JSON.parse(raw);
      return typeof v === "string" ? v : undefined;
    } catch {
      return undefined;
    }
  }
  if (raw === "true" || raw === "false") return raw === "true";
  if (/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(raw)) return Number(raw);
  if (/^[A-Za-z0-9_:./@-]+$/.test(raw)) return raw; // a bare id: lei:529900…, CVE-2024-1
  return undefined;
}

/**
 * The hand-written fact box: one `pred(a, "b", 3)` per line, an optional trailing `.`, and
 * an optional `# source` comment that becomes the fact's src. Blank lines and lines that are
 * only a comment are skipped.
 */
export function parseFactText(text: string): { facts: FactTriple[]; errors: ParseError[] } {
  const facts: FactTriple[] = [];
  const errors: ParseError[] = [];
  text.split(/\r?\n/).forEach((rawLine, i) => {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) return;
    let src = "";
    const hash = commentStart(line);
    if (hash >= 0) {
      src = line.slice(hash + 1).trim();
      line = line.slice(0, hash).trim();
    }
    const m = PRED.exec(line);
    if (!m) return void errors.push({ line: i + 1, message: "expected pred(arg, …)" });
    const parts = splitArgs(m[2] as string);
    if (!parts) return void errors.push({ line: i + 1, message: "unterminated string" });
    const args: FactArg[] = [];
    for (const p of parts) {
      const v = parseArg(p);
      if (v === undefined) return void errors.push({ line: i + 1, message: `cannot read argument ${p || "(empty)"}` });
      args.push(v);
    }
    facts.push([m[1] as string, args, src]);
  });
  return { facts, errors };
}

/** The first `#` outside a string, or -1. */
function commentStart(line: string): number {
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted && ch === "\\") i++;
    else if (ch === '"') quoted = !quoted;
    else if (ch === "#" && !quoted) return i;
  }
  return -1;
}

/** The inverse of parseFactText: strings always quoted so a round trip keeps types. */
export function factsToText(facts: readonly FactTriple[]): string {
  return facts.map(([p, a, src]) => `${factLabel(p, a)}.${src ? `  # ${src.replace(/\r?\n/g, " ")}` : ""}`).join("\n");
}

export interface WorkbenchState {
  program: RuleProgram;
  facts: FactTriple[];
  rules?: string;
  programText?: string;
  /** The candidate's derivations: by default every one is expected. */
  derived?: readonly DerivedFact[];
  expect?: FactPair[];
  /** Facts that must not be derived: by default what the diff removed. */
  forbid?: FactPair[];
  diff?: Diff | null;
}

/** The fixture a run exports (discord-bot/reasoner/testdata/<name>.json). */
export function fixtureFrom(state: WorkbenchState): RuleFixture {
  const fx: RuleFixture = {
    program: state.program,
    facts: state.facts.map(([p, a, s]) => [p, [...a], s]),
    expect: state.expect ?? (state.derived ?? []).map((d) => [d.p, [...d.a]] as FactPair),
    forbid: state.forbid ?? (state.diff?.removed ?? []).map(([p, a]) => [p, [...a]] as FactPair),
  };
  if (state.rules?.trim()) fx.rules = state.rules.trim();
  if (state.programText) fx.program_text = state.programText;
  return fx;
}

/** A fixture name safe as a file name and a Go identifier suffix. */
export function fixtureName(raw: string): string {
  return raw.trim().replace(/[^A-Za-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "rule_fixture";
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}/;

function goArg(a: FactArg): string {
  if (typeof a === "number") return `f(${Number.isFinite(a) ? String(a) : "0"})`;
  if (typeof a === "boolean") return `s(${JSON.stringify(String(a))})`;
  return ISO_DATE.test(a) ? `d(${JSON.stringify(a)})` : `s(${JSON.stringify(a)})`;
}

/** A Go test for main_test.go asserting the fixture with the package's own helpers. */
export function goTestFrom(fx: RuleFixture, name: string): string {
  const ident = fixtureName(name).split(/[_-]+/).map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join("");
  const base = fx.program_text !== undefined ? JSON.stringify(fx.program_text) : `mustRead(${JSON.stringify(PROGRAM_FILES[fx.program])})`;
  const req = fx.rules ? `Request{Rules: ${JSON.stringify(fx.rules)}}` : "Request{}";
  const lines = [
    `func TestRule${ident}(t *testing.T) {`,
    `\tp, err := LoadProgram(compose(${base}, ${req}))`,
    `\tif err != nil {`,
    `\t\tt.Fatal(err)`,
    `\t}`,
    `\tout, err := Evaluate(p, []Fact{`,
    ...fx.facts.map(([p, a, s]) => `\t\tfact(${JSON.stringify(p)}, ${JSON.stringify(s)}${a.map((x) => `, ${goArg(x)}`).join("")}),`),
    `\t})`,
    `\tif err != nil {`,
    `\t\tt.Fatal(err)`,
    `\t}`,
  ];
  const findCall = ([p, a]: FactPair) => `find(t, out, ${JSON.stringify(p)}${a.map((x) => `, argString(${goArg(x)})`).join("")})`;
  for (const e of fx.expect) lines.push(`\tif ${findCall(e)} == nil {`, `\t\tt.Error(${JSON.stringify(`${factLabel(e[0], e[1])} not derived`)})`, `\t}`);
  for (const e of fx.forbid) lines.push(`\tif ${findCall(e)} != nil {`, `\t\tt.Error(${JSON.stringify(`${factLabel(e[0], e[1])} derived`)})`, `\t}`);
  lines.push("}");
  return lines.join("\n") + "\n";
}

// ---- the test-editor view of a run (media/rules.ts, two-pane layout) -------------------

/** One line of the facts box as the editor sees it: a fact, an expectation, or neither. */
export interface FactLine {
  line: number;
  fact?: FactTriple;
  /** `# expect pred(args)` or `# expect not pred(args)`: what the run must (not) derive. */
  expect?: { pair: FactPair; negated: boolean };
}

const EXPECT = /^#\s*expect\s+(not\s+)?(.+?)\s*$/;

/**
 * parseFactText, line by line, keeping each fact's line and reading `# expect …` comments as
 * expectations. Errors keep parseFactText's shape.
 */
export function parseFactLines(text: string): { lines: FactLine[]; errors: ParseError[] } {
  const lines: FactLine[] = [];
  const errors: ParseError[] = [];
  text.split(/\r?\n/).forEach((rawLine, i) => {
    const trimmed = rawLine.trim();
    const n = i + 1;
    const ex = EXPECT.exec(trimmed);
    if (ex) {
      const parsed = parseFactText(ex[2] as string);
      if (parsed.errors.length || parsed.facts.length !== 1) return void errors.push({ line: n, message: "expect: pred(arg, …)" });
      const [p, a] = parsed.facts[0] as FactTriple;
      return void lines.push({ line: n, expect: { pair: [p, a], negated: Boolean(ex[1]) } });
    }
    if (!trimmed || trimmed.startsWith("#")) return void lines.push({ line: n });
    const parsed = parseFactText(rawLine);
    if (parsed.errors.length) return void errors.push({ line: n, message: (parsed.errors[0] as ParseError).message });
    lines.push({ line: n, fact: parsed.facts[0] });
  });
  return { lines, errors };
}

/** The rules each ground fact fed, by fact key: a premise that no rule derived is ground. */
export function premiseRules(derived: readonly DerivedFact[]): Map<string, Set<string>> {
  const made = new Set(derived.map((d) => factKey(d.p, d.a)));
  const out = new Map<string, Set<string>>();
  for (const d of derived) {
    for (const [p, a] of d.premises) {
      const k = factKey(p, a);
      if (made.has(k)) continue;
      let s = out.get(k);
      if (!s) out.set(k, (s = new Set()));
      s.add(d.rule);
    }
  }
  return out;
}

export interface ExpectResult {
  line: number;
  pair: FactPair;
  negated: boolean;
  met: boolean;
}

/** Each expectation against what the run derived. */
export function checkExpectations(lines: readonly FactLine[], derived: readonly DerivedFact[]): ExpectResult[] {
  const made = new Set(derived.map((d) => factKey(d.p, d.a)));
  const out: ExpectResult[] = [];
  for (const l of lines) {
    if (!l.expect) continue;
    const has = made.has(factKey(l.expect.pair[0], l.expect.pair[1]));
    out.push({ line: l.line, pair: l.expect.pair, negated: l.expect.negated, met: l.expect.negated ? !has : has });
  }
  return out;
}

/** A stable hue per rule name, spread around the wheel in first-seen order. */
export function ruleHues(names: readonly string[]): Map<string, number> {
  const out = new Map<string, number>();
  let i = 0;
  for (const n of names) {
    if (out.has(n)) continue;
    out.set(n, (200 + i * 137) % 360);
    i++;
  }
  return out;
}

export interface InspectAtom {
  pred: string;
  /** Facts (given or derived) with this predicate: 0 is why a rule stays silent. */
  count: number;
}
export interface InspectRule {
  name: string;
  origin: RuleInfo["origin"];
  line: number;
  fired: number;
  atoms: InspectAtom[];
}

/**
 * Semgrep's "inspect rule" for Mangle: each rule with how often it fired and, per body
 * predicate, how many facts carried it. A zero names the clause that killed the match.
 */
export function inspectRules(rules: readonly RuleInfo[], facts: readonly FactTriple[], derived: readonly DerivedFact[], fired: Record<string, number>): InspectRule[] {
  const counts = new Map<string, number>();
  for (const [p] of facts) counts.set(p, (counts.get(p) ?? 0) + 1);
  for (const d of derived) counts.set(d.p, (counts.get(d.p) ?? 0) + 1);
  return rules.map((r) => ({
    name: r.name,
    origin: r.origin,
    line: r.line,
    fired: fired[r.name] ?? 0,
    atoms: r.body.map((pred) => ({ pred: pred.replace(/^!/, ""), count: counts.get(pred.replace(/^!/, "")) ?? 0 })),
  }));
}
