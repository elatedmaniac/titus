// Pure helpers behind the Rules panel's Source tab: the params form for an operation, the
// operation's `facts:` block as YAML (read, write, splice back into the spec text), and the
// declarations a set of fact triples needs. The bot validates the YAML (POST
// /api/rules/source/check returns the parsed spec); these helpers only handle the narrow
// YAML the workbench itself writes and the line structure of a spec file, so the extension
// keeps zero runtime dependencies.

import type { FactTriple, OperationInfo, ParamInfo, SourceFactSpec } from "../types";

export interface FormField {
  name: string;
  input: "text" | "number" | "checkbox" | "select";
  type: ParamInfo["type"];
  required: boolean;
  options: string[];
  pattern: string | null;
  initial: string;
  description: string;
  where: "query" | "path";
}

/** One form field per parameter: required first, then in the spec's order. */
export function paramsForm(op: OperationInfo): FormField[] {
  const fields = Object.entries(op.params ?? {}).map(([name, p]): FormField => ({
    name,
    input: p.enum?.length ? "select" : p.type === "boolean" ? "checkbox" : p.type === "integer" || p.type === "number" ? "number" : "text",
    type: p.type ?? "string",
    required: Boolean(p.required),
    options: p.enum ?? [],
    pattern: p.pattern ?? null,
    initial: p.default === null || p.default === undefined ? "" : String(p.default),
    description: p.description ?? "",
    where: p.in ?? "query",
  }));
  return [...fields.filter((f) => f.required), ...fields.filter((f) => !f.required)];
}

/** The typed params to send, and one message per field the form would refuse. */
export function readParams(fields: readonly FormField[], values: Record<string, string>): { params: Record<string, string | number | boolean>; errors: Record<string, string> } {
  const params: Record<string, string | number | boolean> = {};
  const errors: Record<string, string> = {};
  for (const f of fields) {
    const raw = (values[f.name] ?? "").trim();
    if (f.input === "checkbox") {
      if (raw === "true" || raw === "false") params[f.name] = raw === "true";
      else if (f.required) errors[f.name] = "required";
      continue;
    }
    if (!raw) {
      if (f.required) errors[f.name] = "required";
      continue;
    }
    if (f.options.length && !f.options.includes(raw)) {
      errors[f.name] = `one of ${f.options.join(", ")}`;
      continue;
    }
    if (f.type === "integer" || f.type === "number") {
      const n = Number(raw);
      if (!Number.isFinite(n) || (f.type === "integer" && !Number.isInteger(n))) {
        errors[f.name] = f.type === "integer" ? "a whole number" : "a number";
        continue;
      }
      params[f.name] = n;
      continue;
    }
    if (f.pattern) {
      let re: RegExp | null = null;
      try {
        // The pattern is a source spec's own field as the bot publishes it, matched against what
        // this user typed.
        // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
        re = new RegExp(f.pattern);
      } catch {
        re = null; // a Python-only pattern: the bot checks it
      }
      if (re && !re.test(raw)) {
        errors[f.name] = `must match ${f.pattern}`;
        continue;
      }
    }
    params[f.name] = raw;
  }
  return { params, errors };
}

/** {pred: arity} for the triples; a predicate seen with two arities is reported, not guessed. */
export function declsFrom(facts: readonly FactTriple[]): { decls: Record<string, number>; conflicts: string[] } {
  const decls: Record<string, number> = {};
  const conflicts = new Set<string>();
  for (const [p, a] of facts) {
    if (decls[p] === undefined) decls[p] = a.length;
    else if (decls[p] !== a.length) conflicts.add(p);
  }
  for (const p of conflicts) delete decls[p];
  return { decls, conflicts: [...conflicts].sort() };
}

// ---- YAML: the narrow subset of a facts block ----------------------------------------

function scalar(v: string): string {
  return /^[A-Za-z0-9_][A-Za-z0-9_ .:/-]*$/.test(v) && !/^(true|false|null|yes|no|on|off|~)$/i.test(v) && !/:\s|\s#|:$/.test(v) && v.trim() === v ? v : JSON.stringify(v);
}

function flowMap(m: Record<string, string>): string {
  return `{${Object.entries(m)
    .map(([k, v]) => `${scalar(k)}: ${scalar(v)}`)
    .join(", ")}}`;
}

/** A `facts:` block body (without the `facts:` line), indented by `indent` spaces. */
export function factsToYaml(facts: Record<string, SourceFactSpec>, indent = 0): string {
  const pad = " ".repeat(indent);
  const out: string[] = [];
  for (const [pred, f] of Object.entries(facts)) {
    out.push(`${pad}${pred}:`);
    if (f.meaning) out.push(`${pad}  meaning: ${scalar(f.meaning)}`);
    if (f.cues) out.push(`${pad}  cues: ${scalar(f.cues)}`);
    out.push(`${pad}  args: ${flowMap(f.args)}`);
    if (f.kinds && Object.keys(f.kinds).length) out.push(`${pad}  kinds: ${flowMap(f.kinds)}`);
    if (f.single) out.push(`${pad}  single: ${scalar(f.single)}`);
    if (f.optional?.length) out.push(`${pad}  optional: [${f.optional.map(scalar).join(", ")}]`);
    if (f.prefix && Object.keys(f.prefix).length) out.push(`${pad}  prefix: ${flowMap(f.prefix)}`);
    if (f.as_of) out.push(`${pad}  as_of: ${scalar(f.as_of)}`);
  }
  return out.join("\n") + (out.length ? "\n" : "");
}

function unquote(raw: string): string {
  const v = raw.trim();
  if (v.startsWith('"')) return JSON.parse(v) as string;
  if (v.startsWith("'") && v.endsWith("'")) return v.slice(1, -1).replace(/''/g, "'");
  return v;
}

/** Split a flow collection's body at top-level commas. */
function splitFlow(body: string): string[] {
  const out: string[] = [];
  let cur = "";
  let q: string | null = null;
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i] as string;
    if (q) {
      cur += ch;
      if (q === '"' && ch === "\\") cur += body[++i] ?? "";
      else if (ch === q) q = null;
    } else if (ch === '"' || ch === "'") {
      q = ch;
      cur += ch;
    } else if (ch === "{" || ch === "[") {
      depth++;
      cur += ch;
    } else if (ch === "}" || ch === "]") {
      depth--;
      cur += ch;
    } else if (ch === "," && depth === 0) {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out.map((s) => s.trim()).filter(Boolean);
}

/** The first `: ` (or trailing `:`) outside quotes. */
function colonAt(s: string): number {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) {
      if (q === '"' && ch === "\\") i++;
      else if (ch === q) q = null;
    } else if (ch === '"' || ch === "'") q = ch;
    else if (ch === "{" || ch === "[") return -1; // a flow collection before any key
    else if (ch === ":" && (i === s.length - 1 || s[i + 1] === " ")) return i;
  }
  return -1;
}

function stripComment(line: string): string {
  let q: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (q === '"' && ch === "\\") i++;
      else if (ch === q) q = null;
    } else if (ch === '"' || ch === "'") q = ch;
    else if (ch === "#" && (i === 0 || line[i - 1] === " ")) return line.slice(0, i).trimEnd();
  }
  return line.trimEnd();
}

type FlowValue = string | string[] | Record<string, string>;

function flowValue(raw: string): FlowValue {
  const v = raw.trim();
  if (v.startsWith("{") && v.endsWith("}")) {
    const m: Record<string, string> = {};
    for (const part of splitFlow(v.slice(1, -1))) {
      const c = colonAt(part);
      if (c < 0) throw new Error(`expected key: value in ${part}`);
      m[unquote(part.slice(0, c))] = unquote(part.slice(c + 1));
    }
    return m;
  }
  if (v.startsWith("[") && v.endsWith("]")) return splitFlow(v.slice(1, -1)).map(unquote);
  return unquote(v);
}

/**
 * Read a facts block: `pred:` lines at the block's base indent, each with one-line
 * `key: value` fields (flow maps / lists allowed) or nested block maps for args/kinds/prefix.
 * Throws with the 1-based line of the first thing it cannot read.
 */
export function parseFactsYaml(text: string): Record<string, SourceFactSpec> {
  const lines = text.split(/\r?\n/);
  const out: Record<string, SourceFactSpec> = {};
  let base = -1;
  let cur: Record<string, unknown> | null = null;
  let nested: { key: string; indent: number; map: Record<string, string> } | null = null;
  const fail = (i: number, msg: string): never => {
    throw new Error(`line ${i + 1}: ${msg}`);
  };
  lines.forEach((rawLine, i) => {
    const line = stripComment(rawLine);
    if (!line.trim()) return;
    const indent = line.length - line.trimStart().length;
    const t = line.trim();
    if (base < 0) base = indent;
    const c = colonAt(t);
    if (c < 0) fail(i, "expected key: value");
    const key = unquote(t.slice(0, c));
    const rest = t.slice(c + 1).trim();
    if (indent === base) {
      if (rest) fail(i, `predicate ${key} needs its fields on the lines below`);
      cur = {};
      out[key] = cur as unknown as SourceFactSpec;
      nested = null;
      return;
    }
    if (!cur) return fail(i, "field before any predicate");
    if (nested && indent > nested.indent) {
      nested.map[key] = unquote(rest);
      return;
    }
    nested = null;
    if (!rest) {
      const map: Record<string, string> = {};
      cur[key] = map;
      nested = { key, indent, map };
      return;
    }
    try {
      cur[key] = flowValue(rest);
    } catch (err) {
      fail(i, err instanceof Error ? err.message : String(err));
    }
  });
  for (const [pred, f] of Object.entries(out)) {
    if (!f.args || typeof f.args !== "object" || Array.isArray(f.args) || !Object.keys(f.args).length) throw new Error(`${pred}: args must map argument names to columns`);
  }
  return out;
}

// ---- spec text: locating an operation and its facts block -----------------------------

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

/** [start, end) line range of `key:` directly under the block starting at `from` with child indent `childIndent`. */
function childRange(lines: readonly string[], from: number, to: number, key: string): { start: number; end: number; indent: number } | null {
  let childIndent = -1;
  for (let i = from; i < to; i++) {
    const l = lines[i] as string;
    if (!l.trim() || l.trim().startsWith("#")) continue;
    const ind = indentOf(l);
    if (childIndent < 0) childIndent = ind;
    if (ind < childIndent) return null;
    if (ind !== childIndent) continue;
    const t = stripComment(l).trim();
    const c = colonAt(t);
    if (c < 0 || unquote(t.slice(0, c)) !== key) continue;
    let end = i + 1;
    while (end < to) {
      const n = lines[end] as string;
      if (n.trim() && !n.trim().startsWith("#") && indentOf(n) <= ind) break;
      end++;
    }
    // Trailing blank / comment lines belong to whatever follows.
    while (end > i + 1 && !(lines[end - 1] as string).trim()) end--;
    return { start: i, end, indent: ind };
  }
  return null;
}

function opRange(lines: readonly string[], op: string): { start: number; end: number; indent: number } | null {
  const ops = childRange(lines, 0, lines.length, "operations");
  return ops ? childRange(lines, ops.start + 1, ops.end, op) : null;
}

/** The operation's body as stand-alone YAML (dedented), for POST /api/rules/source/project. */
export function operationBlock(specYaml: string, op: string): string | null {
  const lines = specYaml.split(/\r?\n/);
  const r = opRange(lines, op);
  if (!r) return null;
  const body = lines.slice(r.start + 1, r.end);
  const pad = Math.min(...body.filter((l) => l.trim()).map(indentOf));
  return body.map((l) => (l.trim() ? l.slice(Number.isFinite(pad) ? pad : 0) : "")).join("\n") + "\n";
}

/** The operation's `facts:` block body as written (dedented), or "" when it has none. */
export function factsBlock(specYaml: string, op: string): string {
  const lines = specYaml.split(/\r?\n/);
  const r = opRange(lines, op);
  if (!r) return "";
  const f = childRange(lines, r.start + 1, r.end, "facts");
  if (!f) return "";
  const body = lines.slice(f.start + 1, f.end);
  const pad = Math.min(...body.filter((l) => l.trim()).map(indentOf));
  return body.map((l) => (l.trim() ? l.slice(Number.isFinite(pad) ? pad : 0) : l)).join("\n") + (body.length ? "\n" : "");
}

/** The spec text with the operation's facts block replaced by `factsYaml` (dedented YAML). */
export function replaceFactsBlock(specYaml: string, op: string, factsYaml: string): string {
  const lines = specYaml.split(/\r?\n/);
  const r = opRange(lines, op);
  if (!r) throw new Error(`no operation ${op} in the spec`);
  const f = childRange(lines, r.start + 1, r.end, "facts");
  const fieldIndent = f?.indent ?? r.indent + 2;
  const body = factsYaml
    .replace(/\s+$/, "")
    .split("\n")
    .filter((l, i, all) => l.trim() || i < all.length - 1)
    .map((l) => (l.trim() ? " ".repeat(fieldIndent + 2) + l : ""));
  const block = body.length && factsYaml.trim() ? [`${" ".repeat(fieldIndent)}facts:`, ...body] : [];
  const out = f ? [...lines.slice(0, f.start), ...block, ...lines.slice(f.end)] : [...lines.slice(0, r.end), ...block, ...lines.slice(r.end)];
  return out.join("\n");
}

/** The spec's `id:` (top-level), or null. */
export function specId(specYaml: string): string | null {
  const m = /^id:\s*["']?([a-z][a-z0-9_]{1,30})["']?\s*(#.*)?$/m.exec(specYaml);
  return m ? (m[1] as string) : null;
}

/** The spec's `auth.secret` environment variable name, or null. */
export function specSecret(specYaml: string): string | null {
  const lines = specYaml.split(/\r?\n/);
  const auth = childRange(lines, 0, lines.length, "auth");
  if (!auth) return null;
  const head = stripComment(lines[auth.start] as string).trim();
  const inline = head.slice(colonAt(head) + 1).trim();
  if (inline.startsWith("{")) {
    const v = flowValue(inline);
    return typeof v === "object" && !Array.isArray(v) && v["secret"] ? v["secret"] : null;
  }
  const s = childRange(lines, auth.start + 1, auth.end, "secret");
  if (!s) return null;
  const t = stripComment(lines[s.start] as string).trim();
  return unquote(t.slice(colonAt(t) + 1)) || null;
}

/** A draft spec to start from, in the shape sources/*.yaml use. */
export function specTemplate(id = "new_source"): string {
  return `# Draft source spec from the Titus rules workbench. Validated by the bot on Check.
id: ${id}
class: query_api
title: New source
rank: 1
domain: ${id}
subjects: []
coverage: >-
  What the source holds and how its records are identified (at least ten characters).
base_url: https://api.example.org/v1
hosts: [api.example.org]
limits: {rows: 2000, seconds: 60, bytes: 20000000}
approval: none
operations:
  lookup:
    description: One record by id.
    path: /records/{id}.json
    params:
      id: {type: string, required: true, description: "The record id", in: path}
    response:
      format: json
      records: ""
      single: true
    columns: [id, name]
    facts:
      name:
        args: {id: id, name: name}
`;
}

/** The spec text with its top-level `id:` replaced (a rename after a 409 on a baked id). */
export function renameSpecId(specYaml: string, id: string): string {
  if (!/^[a-z][a-z0-9_]{1,30}$/.test(id)) throw new Error("an id is a-z, 0-9, _ (2-31 characters, starting with a letter)");
  if (!/^id:.*$/m.test(specYaml)) return `id: ${id}\n${specYaml}`;
  return specYaml.replace(/^id:.*$/m, `id: ${id}`);
}

// "Save as source spec" = write the workspace file, then register it with the running bot.
export type SaveState =
  | { step: "idle" }
  | { step: "writing"; id: string }
  | { step: "registering"; id: string }
  | { step: "live"; id: string; replaced: boolean; note: string }
  | { step: "conflict"; id: string; message: string }
  | { step: "invalid"; id: string; message: string }
  | { step: "failed"; id: string; message: string };

export type SaveEvent =
  | { kind: "start"; id: string }
  | { kind: "written" }
  | { kind: "cancelled" }
  | { kind: "registered"; status: "live" | "replaced"; note: string }
  | { kind: "error"; status: number; message: string }
  | { kind: "renamed"; id: string };

/** The save flow's transitions; an event that does not fit the state leaves it unchanged. */
export function saveStep(s: SaveState, e: SaveEvent): SaveState {
  switch (e.kind) {
    case "start":
      return s.step === "writing" || s.step === "registering" ? s : { step: "writing", id: e.id };
    case "cancelled":
      return s.step === "writing" ? { step: "idle" } : s;
    case "written":
      return s.step === "writing" ? { step: "registering", id: s.id } : s;
    case "registered":
      return s.step === "registering" ? { step: "live", id: s.id, replaced: e.status === "replaced", note: e.note } : s;
    case "error":
      if (s.step !== "registering" && s.step !== "writing") return s;
      if (s.step === "registering" && e.status === 409) return { step: "conflict", id: s.id, message: e.message };
      if (s.step === "registering" && e.status === 400) return { step: "invalid", id: s.id, message: e.message };
      return { step: "failed", id: s.id, message: e.message };
    case "renamed":
      // Renaming answers a conflict: write the file under the new id and register again.
      return s.step === "conflict" ? { step: "writing", id: e.id } : s;
  }
}

/** What the owner is told for a state (null while the flow is still working). */
export function saveMessage(s: SaveState): string | null {
  switch (s.step) {
    case "live":
      return `${s.id} ${s.replaced ? "replaced" : "registered"}: ${s.note || "live now; durable after the next image build"}`;
    case "conflict":
      return `${s.id} is a spec baked into the image with different content (${s.message}). Rename the id to try it beside the baked one, or rebuild the image to change it.`;
    case "invalid":
      return `${s.id} was written but the bot refused it: ${s.message}`;
    case "failed":
      return `${s.id}: ${s.message}`;
    default:
      return null;
  }
}
