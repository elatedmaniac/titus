// Completion, signature help and hover for Mangle rule files, from what the bot already
// publishes (`GET /api/rules/programs`: the checker's vocabulary, each program's source)
// and from the file being edited. No model is involved: every suggestion is a predicate
// that exists or a variable the rule already binds. No `vscode` import, so vitest runs it
// directly (test/mangleComplete.test.ts); src/mangleLanguage.ts adapts it to the editor.

import type { RulesPrograms } from "../types";

export interface Predicate {
  name: string;
  /** Argument names as variables ("Member", "Ticker"); `A1…` where a source gives none. */
  args: string[];
  /** The kind of each argument ("entity", "date"), "" when unknown. */
  kinds: string[];
  /** What the predicate means, from the checker's vocabulary; "" otherwise. */
  meaning: string;
  /** Where it comes from, for the detail line. */
  origin: string;
}

export type Index = Map<string, Predicate>;

interface Frame {
  /** The identifier before the opening bracket; "" for a list, a struct or a bare group. */
  name: string;
  arg: number;
}

interface Scan {
  /** The cursor is inside a `#` comment or a string: nothing is offered there. */
  quiet: boolean;
  /** Where the clause the cursor is in begins. */
  clauseStart: number;
  /** Open brackets at the cursor, outermost first. */
  frames: Frame[];
}

const WORD = /[A-Za-z_]\w*$/;
const isDigit = (c: string | undefined): boolean => c !== undefined && c >= "0" && c <= "9";

/** One pass over `text[0, end)`: strings, comments, clause ends and open brackets. */
function scan(text: string, end: number, onClause?: (start: number, stop: number) => void): Scan {
  let clauseStart = 0;
  let frames: Frame[] = [];
  let i = 0;
  while (i < end) {
    const c = text[i]!;
    if (c === "#") {
      const nl = text.indexOf("\n", i);
      if (nl === -1 || nl >= end) return { quiet: true, clauseStart, frames };
      i = nl + 1;
      continue;
    }
    if (c === '"') {
      i++;
      while (i < end && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      if (i >= end) return { quiet: true, clauseStart, frames };
    } else if (c === "(" || c === "[" || c === "{") {
      const before = c === "(" ? /[A-Za-z_:][\w:]*$/.exec(text.slice(Math.max(0, i - 80), i)) : null;
      frames.push({ name: before ? before[0] : "", arg: 0 });
    } else if (c === ")" || c === "]" || c === "}") {
      frames.pop();
    } else if (c === ",") {
      const top = frames[frames.length - 1];
      if (top) top.arg++;
    } else if (c === "." && !(isDigit(text[i - 1]) && isDigit(text[i + 1])) && frames.length === 0) {
      onClause?.(clauseStart, i);
      clauseStart = i + 1;
      frames = [];
    }
    i++;
  }
  return { quiet: false, clauseStart, frames };
}

/** "ultimate_parent" -> "UltimateParent": a vocabulary argument as a Mangle variable. */
export function variableName(arg: string): string {
  const name = arg.split(/[^A-Za-z0-9]+/).filter(Boolean).map((w) => w[0]!.toUpperCase() + w.slice(1)).join("");
  return /^[A-Z]/.test(name) ? name : `A${name}`;
}

/** The predicates a Mangle text declares (`Decl p(A, B).`) or defines (a clause head), with
 * the argument names it writes. A declaration wins over a head; the first of each wins. */
export function signaturesIn(text: string, origin: string): Predicate[] {
  const found = new Map<string, Predicate & { decl: boolean }>();
  scan(text, text.length, (start, stop) => {
    const clause = text.slice(start, stop).replace(/#[^\n]*/g, "");
    const m = /^\s*(Decl\s+)?([a-z_]\w*)\(/.exec(clause);
    if (!m) return;
    const name = m[2]!;
    const decl = Boolean(m[1]);
    const had = found.get(name);
    if (had && (had.decl || !decl)) return;
    const args: string[] = [];
    let depth = 0;
    let piece = "";
    let closed = false;
    for (let i = m[0].length; i < clause.length && !closed; i++) {
      const c = clause[i]!;
      if (c === '"') {
        const stopAt = clause.indexOf('"', i + 1);
        piece += clause.slice(i, stopAt === -1 ? clause.length : stopAt + 1);
        i = stopAt === -1 ? clause.length : stopAt;
      } else if ("([{".includes(c)) { depth++; piece += c; }
      else if (")]}".includes(c) && depth > 0) { depth--; piece += c; }
      else if (c === ")") { closed = true; if (piece.trim() || args.length) args.push(piece.trim()); }
      else if (c === "," && depth === 0) { args.push(piece.trim()); piece = ""; }
      else piece += c;
    }
    if (!closed) return;
    const named = args.map((a, i) => (/^[A-Z]\w*$/.test(a) ? a : `A${i + 1}`));
    found.set(name, { name, args: named, kinds: named.map(() => ""), meaning: "", origin, decl });
  });
  return [...found.values()].map(({ decl: _decl, ...p }) => p);
}

/** Every predicate a rule may use: the checker's vocabulary (with meanings and kinds), then
 * what each program's own source declares or defines. */
export function buildIndex(published: RulesPrograms | undefined): Index {
  const index: Index = new Map();
  if (!published) return index;
  for (const [name, v] of Object.entries(published.vocabulary)) {
    index.set(name, {
      name,
      args: v.args.map(variableName),
      kinds: v.args.map((a) => published.arg_kind[a] ?? ""),
      meaning: v.meaning,
      origin: "checker vocabulary",
    });
  }
  for (const program of published.programs) {
    for (const p of signaturesIn(program.source, program.file)) if (!index.has(p.name)) index.set(p.name, p);
  }
  return index;
}

/** The published index with the open file's own declarations and heads on top: a predicate
 * being written now is offered before it is saved, and its argument names are the file's. */
export function withDocument(index: Index, text: string): Index {
  const out: Index = new Map(index);
  for (const p of signaturesIn(text, "this file")) {
    const known = index.get(p.name);
    out.set(p.name, known && known.args.length === p.args.length ? { ...known, args: known.meaning ? known.args : p.args } : p);
  }
  return out;
}

export function signatureLabel(p: Predicate): string {
  return `${p.name}(${p.args.join(", ")})`;
}

/** The variables the clause around `offset` already uses, in order of first appearance. */
function clauseVariables(text: string, clauseStart: number, offset: number): string[] {
  const rest = /\.(\s|$)/.exec(text.slice(offset));
  const clause = text.slice(clauseStart, rest ? offset + rest.index : text.length).replace(/#[^\n]*/g, "").replace(/"(?:[^"\\]|\\.)*"/g, '""');
  const typing = WORD.exec(text.slice(clauseStart, offset))?.[0];
  const seen: string[] = [];
  for (const m of clause.matchAll(/(?<![\w/:])[A-Z]\w*/g)) {
    // The word under the cursor is what is being typed, not a variable to offer back.
    if (m[0] === typing && clauseStart + m.index! + m[0].length === offset) continue;
    if (!seen.includes(m[0])) seen.push(m[0]);
  }
  return seen;
}

export interface Suggestion {
  label: string;
  kind: "predicate" | "variable";
  /** One line beside the label. */
  detail: string;
  /** Shown in the side panel; markdown. */
  documentation: string;
  /** What to insert, as a VS Code snippet (tab stops `${1:Name}`). */
  snippet: string;
  /** Lower sorts first. */
  rank: number;
}

/** What to offer at `offset`: predicates where an atom can start, variables inside an
 * atom's arguments or when the word begins with a capital. Nothing in comments or strings. */
export function completions(index: Index, text: string, offset: number): Suggestion[] {
  const at = scan(text, offset);
  if (at.quiet) return [];
  const prefix = WORD.exec(text.slice(0, offset))?.[0] ?? "";
  const frame = at.frames[at.frames.length - 1];
  const inArgs = Boolean(frame);
  const out: Suggestion[] = [];
  if (inArgs || /^[A-Z]/.test(prefix)) {
    const vars = clauseVariables(text, at.clauseStart, offset);
    // The name the predicate gives this position comes first: `stock_trade(Member, |` -> Ticker.
    const expected = frame ? index.get(frame.name)?.args[frame.arg] : undefined;
    const kind = frame ? (index.get(frame.name)?.kinds[frame.arg] ?? "") : "";
    if (expected && !vars.includes(expected)) {
      out.push({ label: expected, kind: "variable", detail: `argument ${frame!.arg + 1} of ${frame!.name}${kind ? ` · ${kind}` : ""}`, documentation: "", snippet: expected, rank: 0 });
    }
    vars.forEach((v, i) => out.push({
      label: v,
      kind: "variable",
      detail: v === expected ? `argument ${frame!.arg + 1} of ${frame!.name}, bound in this rule` : "bound in this rule",
      documentation: "",
      snippet: v,
      rank: v === expected ? 0 : 1 + i,
    }));
    return out.filter((s) => s.label.startsWith(prefix));
  }
  // An atom's name: with its arguments as tab stops, unless the brackets are already there.
  const hasCall = /^\w*\(/.test(text.slice(offset));
  for (const p of index.values()) {
    if (!p.name.startsWith(prefix)) continue;
    const stops = p.args.map((a, i) => `\${${i + 1}:${a}}`).join(", ");
    out.push({
      label: p.name,
      kind: "predicate",
      detail: `(${p.args.join(", ")}) · ${p.origin}`,
      documentation: describe(p),
      snippet: hasCall ? p.name : `${p.name}(${stops})`,
      rank: p.origin === "this file" ? 0 : p.meaning ? 1 : 2,
    });
  }
  return out;
}

export interface Signature {
  label: string;
  /** [start, end) of each argument in `label`. */
  parameters: Array<[number, number]>;
  /** Per-argument note: its kind. */
  notes: string[];
  active: number;
  documentation: string;
}

/** The predicate whose arguments the cursor is in, and which argument. */
export function signatureAt(index: Index, text: string, offset: number): Signature | undefined {
  const at = scan(text, offset);
  if (at.quiet) return undefined;
  for (let i = at.frames.length - 1; i >= 0; i--) {
    const frame = at.frames[i]!;
    const p = index.get(frame.name);
    if (!p) continue;
    const label = signatureLabel(p);
    const parameters: Array<[number, number]> = [];
    let cursor = p.name.length + 1;
    for (const a of p.args) {
      parameters.push([cursor, cursor + a.length]);
      cursor += a.length + 2;
    }
    return { label, parameters, notes: p.kinds, active: Math.min(frame.arg, Math.max(0, p.args.length - 1)), documentation: p.meaning };
  }
  return undefined;
}

function describe(p: Predicate): string {
  const kinds = p.kinds.some(Boolean) ? p.args.map((a, i) => `- \`${a}\`: ${p.kinds[i] || "any"}`).join("\n") : "";
  return [p.meaning, kinds, `_${p.origin}_`].filter(Boolean).join("\n\n");
}

export interface Hover {
  /** [start, end) of the word in the text. */
  range: [number, number];
  signature: string;
  documentation: string;
}

/** The predicate under `offset`, outside comments and strings. */
export function hoverAt(index: Index, text: string, offset: number): Hover | undefined {
  const start = offset - (WORD.exec(text.slice(0, offset))?.[0].length ?? 0);
  const word = /^[A-Za-z_]\w*/.exec(text.slice(start))?.[0];
  if (!word || scan(text, start).quiet) return undefined;
  const p = index.get(word);
  return p ? { range: [start, start + word.length], signature: signatureLabel(p), documentation: describe(p) } : undefined;
}
