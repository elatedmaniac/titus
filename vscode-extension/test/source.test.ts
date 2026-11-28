import { describe, expect, it } from "vitest";
import { declsFrom, factsBlock, factsToYaml, operationBlock, paramsForm, parseFactsYaml, readParams, replaceFactsBlock, specId, specSecret, specTemplate } from "../src/model/source";
import type { OperationInfo } from "../src/types";

const op: OperationInfo = {
  description: "search",
  path: "/search.json",
  params: {
    page: { type: "integer", default: 0 },
    q: { type: "string", required: true },
    "state[id]": { type: "string", pattern: "^[A-Z]{2}$" },
    kind: { type: "string", enum: ["a", "b"] },
    live: { type: "boolean" },
  },
};

const SPEC = `id: demo_src
class: query_api
auth: {kind: header, name: X-Key, secret: DEMO_KEY}
operations:
  search:
    description: find
    path: /s
    columns: [ein, name]
    facts:
      # a hit names it
      name:
        args: {id: ein, name: name}
        prefix: {id: "ein:"}

  other:
    description: x
    path: /o
`;

describe("params form", () => {
  it("puts required fields first and picks inputs by type", () => {
    const f = paramsForm(op);
    expect(f.map((x) => x.name)).toEqual(["q", "page", "state[id]", "kind", "live"]);
    expect(f.map((x) => x.input)).toEqual(["text", "number", "text", "select", "checkbox"]);
    expect(f[1]?.initial).toBe("0");
  });
  it("types values and refuses what the spec would", () => {
    const f = paramsForm(op);
    expect(readParams(f, { q: " red cross ", page: "2", "state[id]": "NY", kind: "a", live: "true" })).toEqual({ params: { q: "red cross", page: 2, "state[id]": "NY", kind: "a", live: true }, errors: {} });
    expect(readParams(f, { page: "1.5", "state[id]": "ny", kind: "c" }).errors).toEqual({ q: "required", page: "a whole number", "state[id]": "must match ^[A-Z]{2}$", kind: "one of a, b" });
  });
});

describe("facts block YAML", () => {
  const facts = {
    nonprofit_state: { meaning: "the state: where it is", cues: "based|in [A-Z]{2}\\b", args: { id: "ein", state: "state" }, kinds: { id: "entity", state: "text" }, single: "state", prefix: { id: "ein:" } },
    name: { args: { id: "ein", name: "name" }, optional: ["name"] },
  };
  it("round-trips what it writes", () => {
    expect(parseFactsYaml(factsToYaml(facts))).toEqual(facts);
  });
  it("reads block maps and comments as specs write them", () => {
    expect(parseFactsYaml("p_x:\n  args:\n    id: ein   # the id\n  single: id\n")).toEqual({ p_x: { args: { id: "ein" }, single: "id" } });
  });
  it("says which line it cannot read", () => {
    expect(() => parseFactsYaml("p_x:\n  args {id: ein}\n")).toThrow(/line 2/);
    expect(() => parseFactsYaml("p_x:\n  single: id\n")).toThrow(/args/);
  });
});

describe("spec text", () => {
  it("finds an operation and its facts block", () => {
    expect(operationBlock(SPEC, "other")).toBe("description: x\npath: /o\n");
    expect(factsBlock(SPEC, "search")).toBe('# a hit names it\nname:\n  args: {id: ein, name: name}\n  prefix: {id: "ein:"}\n');
    expect(factsBlock(SPEC, "other")).toBe("");
    expect(operationBlock(SPEC, "nope")).toBeNull();
  });
  it("replaces or adds a facts block in place", () => {
    const next = replaceFactsBlock(SPEC, "search", "cvss_x:\n  args: {id: ein}\n");
    expect(factsBlock(next, "search")).toBe("cvss_x:\n  args: {id: ein}\n");
    expect(operationBlock(next, "other")).toBe("description: x\npath: /o\n");
    const added = replaceFactsBlock(SPEC, "other", "q_y:\n  args: {id: ein}\n");
    expect(factsBlock(added, "other")).toBe("q_y:\n  args: {id: ein}\n");
    expect(factsBlock(added, "search")).toContain("name:");
    const removed = replaceFactsBlock(SPEC, "search", "");
    expect(factsBlock(removed, "search")).toBe("");
  });
  it("reads the id and the secret's env name; the template is self-consistent", () => {
    expect(specId(SPEC)).toBe("demo_src");
    expect(specSecret(SPEC)).toBe("DEMO_KEY");
    expect(specSecret("auth:\n  kind: bearer\n  secret: TOKEN_X\n")).toBe("TOKEN_X");
    expect(specSecret("id: x\n")).toBeNull();
    const t = specTemplate("abc");
    expect(specId(t)).toBe("abc");
    expect(parseFactsYaml(factsBlock(t, "lookup"))).toEqual({ name: { args: { id: "id", name: "name" } } });
  });
});

describe("declsFrom", () => {
  it("gives arities and refuses a predicate seen with two", () => {
    expect(
      declsFrom([
        ["a", ["x"], ""],
        ["b", ["x", 1], ""],
        ["a", ["y"], ""],
        ["c", ["x"], ""],
        ["c", ["x", "y"], ""],
      ]),
    ).toEqual({ decls: { a: 1, b: 2 }, conflicts: ["c"] });
  });
});

import { renameSpecId, saveMessage, saveStep, type SaveState } from "../src/model/source";

describe("save flow", () => {
  const idle: SaveState = { step: "idle" };
  it("write then register goes live", () => {
    let s = saveStep(idle, { kind: "start", id: "demo" });
    expect(s).toEqual({ step: "writing", id: "demo" });
    s = saveStep(s, { kind: "written" });
    expect(s.step).toBe("registering");
    s = saveStep(s, { kind: "registered", status: "replaced", note: "live now; durable after the next image build" });
    expect(s).toEqual({ step: "live", id: "demo", replaced: true, note: "live now; durable after the next image build" });
    expect(saveMessage(s)).toBe("demo replaced: live now; durable after the next image build");
  });
  it("409 is a conflict a rename answers; 400 invalid; other errors fail", () => {
    const reg = saveStep(saveStep(idle, { kind: "start", id: "baked" }), { kind: "written" });
    const c = saveStep(reg, { kind: "error", status: 409, message: "baked" });
    expect(c.step).toBe("conflict");
    expect(saveMessage(c)).toMatch(/Rename the id/);
    expect(saveStep(c, { kind: "renamed", id: "baked_draft" })).toEqual({ step: "writing", id: "baked_draft" });
    expect(saveStep(reg, { kind: "error", status: 400, message: "bad" }).step).toBe("invalid");
    expect(saveStep(reg, { kind: "error", status: 503, message: "down" }).step).toBe("failed");
  });
  it("ignores events that do not fit, and a cancelled dialog returns to idle", () => {
    expect(saveStep(idle, { kind: "written" })).toBe(idle);
    expect(saveStep(idle, { kind: "renamed", id: "x" })).toBe(idle);
    const w = saveStep(idle, { kind: "start", id: "a_b" });
    expect(saveStep(w, { kind: "start", id: "other" })).toBe(w);
    expect(saveStep(w, { kind: "cancelled" })).toEqual(idle);
    expect(saveMessage(w)).toBeNull();
  });
  it("renames the top-level id only", () => {
    expect(renameSpecId("# c\nid: old\nops:\n  id: keep\n", "new_id")).toBe("# c\nid: new_id\nops:\n  id: keep\n");
    expect(() => renameSpecId("id: x\n", "Bad")).toThrow();
  });
});
