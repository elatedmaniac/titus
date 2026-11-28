import { describe, expect, it } from "vitest";
import { checkExpectations, diagnosticsToVscode, diffDerivations, factKey, factsToText, fixtureFrom, fixtureName, goTestFrom, inspectRules, parseFactLines, parseFactText, premiseRules, proofTree, ruleHues } from "../src/model/rules";
import type { DerivedFact, RuleInfo } from "../src/types";

const derived: DerivedFact[] = [
  { p: "owned_by", a: ["sub", "mid"], rule: "direct", origin: "core", premises: [["direct_parent", ["sub", "mid"], "S1 gleif(sub)"]] },
  { p: "owned_by", a: ["mid", "top"], rule: "direct", origin: "core", premises: [["direct_parent", ["mid", "top"], "S2 gleif(mid)"]] },
  {
    p: "owned_by",
    a: ["sub", "top"],
    rule: "transitive",
    origin: "override",
    premises: [
      ["direct_parent", ["sub", "mid"], "S1 gleif(sub)"],
      ["owned_by", ["mid", "top"], ""],
    ],
    absent: [["sanctioned", ["sub"]]],
  },
];

describe("proofTree", () => {
  it("unfolds derived premises down to sourced ground facts", () => {
    const t = proofTree(derived, ["owned_by", ["sub", "top"]]);
    expect(t.rule).toBe("transitive");
    expect(t.origin).toBe("override");
    expect(t.absent).toEqual([["sanctioned", ["sub"]]]);
    expect(t.children[0]).toMatchObject({ fact: ["direct_parent", ["sub", "mid"]], src: "S1 gleif(sub)", children: [] });
    expect(t.children[1]?.rule).toBe("direct");
    expect(t.children[1]?.children[0]?.src).toBe("S2 gleif(mid)");
  });
  it("stops at a cycle instead of recursing forever", () => {
    const cyc: DerivedFact[] = [{ p: "a", a: ["x"], rule: "loop", origin: "core", premises: [["a", ["x"], ""]] }];
    const t = proofTree(cyc, ["a", ["x"]]);
    expect(t.children[0]?.repeat).toBe(true);
  });
  it("a fact nobody derived is a leaf", () => {
    expect(proofTree(derived, ["kev", ["CVE-1"]])).toEqual({ fact: ["kev", ["CVE-1"]], src: "", children: [], absent: [] });
  });
});

describe("diffDerivations", () => {
  it("reports added and removed facts by rule, typed args distinct", () => {
    const base: DerivedFact[] = [derived[0] as DerivedFact, { p: "n", a: [1], rule: "num", origin: "core", premises: [] }];
    const cand: DerivedFact[] = [...derived, { p: "n", a: ["1"], rule: "num", origin: "core", premises: [] }];
    const d = diffDerivations(base, cand);
    expect(d.added).toEqual([
      ["owned_by", ["mid", "top"]],
      ["owned_by", ["sub", "top"]],
      ["n", ["1"]],
    ]);
    expect(d.removed).toEqual([["n", [1]]]);
    expect(d.by_rule).toEqual({ direct: { added: 1, removed: 0 }, transitive: { added: 1, removed: 0 }, num: { added: 1, removed: 1 } });
  });
});

describe("diagnosticsToVscode", () => {
  it("maps 1-based server positions to clamped 0-based ranges and severities", () => {
    const lines = ["Decl a(X).", "b(X) :- a(X)."];
    const out = diagnosticsToVscode(
      [
        { severity: "error", line: 2, col: 1, message: "no name", source: "engine" },
        { severity: "warning", line: 99, col: 50, message: "far", source: "lint" },
        { severity: "info", line: 0, col: 0, message: "zero", source: "lint" },
      ],
      lines,
    );
    expect(out[0]).toEqual({ range: { start: { line: 1, character: 0 }, end: { line: 1, character: 13 } }, severity: 0, message: "no name", source: "mangle engine" });
    expect(out[1]?.range.start).toEqual({ line: 1, character: 13 });
    expect(out[1]?.severity).toBe(1);
    expect(out[2]?.range.start).toEqual({ line: 0, character: 0 });
    expect(out[2]?.severity).toBe(2);
  });
});

describe("fact text", () => {
  it("parses quoted, bare, numeric and boolean args with a source comment", () => {
    const { facts, errors } = parseFactText('direct_parent("sub, inc", lei:529900).  # S1 gleif(x)\n\n# note\ncvss(CVE-2024-1, 9.8, true)\n');
    expect(errors).toEqual([]);
    expect(facts).toEqual([
      ["direct_parent", ["sub, inc", "lei:529900"], "S1 gleif(x)"],
      ["cvss", ["CVE-2024-1", 9.8, true], ""],
    ]);
  });
  it("reports the line of what it cannot read", () => {
    const { errors } = parseFactText('ok("a")\nnot a fact\nbad("open)\nworse(a b)');
    expect(errors.map((e) => e.line)).toEqual([2, 3, 4]);
  });
  it("round-trips through factsToText keeping types", () => {
    const facts = [
      ["p", ["a # not a comment", 3, false, "2023-10-18"], "S9 tool(x)"],
      ["q", [], ""],
    ] as [string, (string | number | boolean)[], string][];
    expect(parseFactText(factsToText(facts)).facts).toEqual(facts);
  });
});

describe("fixtures", () => {
  const facts: [string, string[], string][] = [
    ["direct_parent", ["sub", "mid"], "S1"],
    ["direct_parent", ["mid", "top"], "S2"],
  ];
  it("expects every derivation and forbids what the diff removed", () => {
    const fx = fixtureFrom({ program: "research", facts, rules: "  # r\nx(A) :- y(A).  ", derived, diff: { added: [], removed: [["owned_by", ["top", "sub"]]], by_rule: {} } });
    expect(fx.expect).toHaveLength(3);
    expect(fx.forbid).toEqual([["owned_by", ["top", "sub"]]]);
    expect(fx.rules).toBe("# r\nx(A) :- y(A).");
    expect(fx.program_text).toBeUndefined();
  });
  it("writes a Go test against the package helpers", () => {
    const fx = fixtureFrom({ program: "research", facts: [["kev", ["CVE-1", "2023-10-18", 9.5], "S6"]], expect: [["exploited", ["CVE-1"]]], forbid: [] });
    const go = goTestFrom(fx, "kev date/score");
    expect(go).toContain("func TestRuleKevDateScore(t *testing.T) {");
    expect(go).toContain('LoadProgram(compose(mustRead("rules.mg"), Request{}))');
    expect(go).toContain('fact("kev", "S6", s("CVE-1"), d("2023-10-18"), f(9.5)),');
    expect(go).toContain('if find(t, out, "exploited", argString(s("CVE-1"))) == nil {');
    expect(fixtureName("../evil name!")).toBe("evil_name");
  });
});

describe("test-editor helpers", () => {
  const derived: DerivedFact[] = [
    { p: "owned_by", a: ["sub", "top"], rule: "transitive ownership", origin: "core", premises: [["direct_parent", ["sub", "mid"], "S1"], ["owned_by", ["mid", "top"], ""]] },
    { p: "owned_by", a: ["mid", "top"], rule: "direct ownership", origin: "core", premises: [["direct_parent", ["mid", "top"], ""]] },
  ];
  it("reads facts by line and expectations from comments", () => {
    const r = parseFactLines('direct_parent("sub", "mid").\n\n# expect owned_by("sub", "top")\n# expect not owned_by("top", "sub")\nbroken(');
    expect(r.lines[0]?.fact?.[0]).toBe("direct_parent");
    expect(r.lines[1]).toEqual({ line: 2 });
    expect(r.lines[2]?.expect).toEqual({ pair: ["owned_by", ["sub", "top"]], negated: false });
    expect(r.lines[3]?.expect?.negated).toBe(true);
    expect(r.errors).toEqual([{ line: 5, message: "expected pred(arg, …)" }]);
  });
  it("maps ground premises to the rules they fed, skipping derived ones", () => {
    const m = premiseRules(derived);
    expect(Array.from(m.get(factKey("direct_parent", ["sub", "mid"])) ?? [])).toEqual(["transitive ownership"]);
    expect(m.has(factKey("owned_by", ["mid", "top"]))).toBe(false);
  });
  it("checks expectations against the derivations", () => {
    const lines = parseFactLines('# expect owned_by("sub", "top")\n# expect not owned_by("sub", "top")\n# expect owned_by("x", "y")').lines;
    expect(checkExpectations(lines, derived).map((e) => e.met)).toEqual([true, false, false]);
  });
  it("counts body predicates per rule so a zero names the silent clause", () => {
    const rules: RuleInfo[] = [{ name: "funded vote", head: "funded_vote", body: ["funded_by", "voted"], line: 9, origin: "core" }];
    const got = inspectRules(rules, [["voted", ["m", "b"], "S2"]], derived, {});
    expect(got[0]?.atoms).toEqual([{ pred: "funded_by", count: 0 }, { pred: "voted", count: 1 }]);
    expect(got[0]?.fired).toBe(0);
  });
  it("gives each rule a stable distinct hue", () => {
    const h = ruleHues(["a", "b", "a"]);
    expect(h.size).toBe(2);
    expect(h.get("a")).not.toBe(h.get("b"));
  });
});
