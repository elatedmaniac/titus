import { describe, expect, it } from "vitest";
import { buildIndex, completions, hoverAt, signatureAt, signaturesIn, variableName, withDocument } from "../src/model/mangleComplete";
import type { RulesPrograms } from "../src/types";

const SOURCE = `# ownership
Decl row(RowId, Tool).
Decl cell(RowId, Column, Value) bound [/string, /string, /any].

# a direct parent is an owner
owned_by(C, P) :- direct_parent(C, P).
owned_by(C, P) :-
  direct_parent(C, M),
  owned_by(M, P).
urgent(C) :- exploited(C), cvss(C, S), :float:ge(S, 9.0).
conflict("two parents. really", C, P, Q) :- ultimate_parent(C, P), ultimate_parent(C, Q), P != Q.
`;

const published: RulesPrograms = {
  programs: [{ name: "research", file: "rules.mg", source: SOURCE, declared: { row: 2, cell: 3 }, rules: [] }],
  vocabulary: {
    stock_trade: { args: ["member", "ticker", "side", "date", "range", "record"], meaning: "a member's disclosed stock trade", cues: "", single: null },
    cvss: { args: ["id", "score"], meaning: "a CVE's CVSS base score", cues: "", single: 1 },
    ultimate_parent: { args: ["child", "ultimate_parent"], meaning: "the top of an ownership chain", cues: "", single: null },
  },
  arg_kind: { member: "entity", ticker: "entity", side: "trade_side", date: "date", range: "text", record: "text", id: "id", score: "number" },
  approved_rules: "",
};
const index = buildIndex(published);
/** `|` marks the cursor. */
const at = (text: string): [string, number] => [text.replace("|", ""), text.indexOf("|")];
const labels = (text: string, idx = index) => completions(idx, ...at(text)).sort((a, b) => a.rank - b.rank).map((s) => s.label);

describe("mangle completion", () => {
  it("names vocabulary arguments as variables", () => {
    expect(variableName("ultimate_parent")).toBe("UltimateParent");
    expect(variableName("id")).toBe("Id");
    expect(variableName("3d")).toBe("A3d");
  });

  it("reads declarations and heads, across lines, past dots in strings and numbers", () => {
    const got = Object.fromEntries(signaturesIn(SOURCE, "rules.mg").map((p) => [p.name, p.args]));
    expect(got).toEqual({
      row: ["RowId", "Tool"],
      cell: ["RowId", "Column", "Value"],
      owned_by: ["C", "P"],
      urgent: ["C"],
      conflict: ["A1", "C", "P", "Q"],
    });
  });

  it("indexes the vocabulary with kinds, then each program's own predicates", () => {
    expect(index.get("stock_trade")).toMatchObject({ args: ["Member", "Ticker", "Side", "Date", "Range", "Record"], origin: "checker vocabulary" });
    expect(index.get("cvss")!.kinds).toEqual(["id", "number"]);
    expect(index.get("owned_by")).toMatchObject({ args: ["C", "P"], origin: "rules.mg", meaning: "" });
    expect(buildIndex(undefined).size).toBe(0);
  });

  it("offers predicates where an atom starts, with arguments as tab stops", () => {
    const got = completions(index, ...at("big(M) :- sto|"));
    expect(got.map((s) => s.label)).toEqual(["stock_trade"]);
    expect(got[0]!.snippet).toBe("stock_trade(${1:Member}, ${2:Ticker}, ${3:Side}, ${4:Date}, ${5:Range}, ${6:Record})");
    expect(got[0]!.documentation).toContain("a member's disclosed stock trade");
    expect(got[0]!.documentation).toContain("`Side`: trade_side");
    // Brackets already typed: the name alone.
    expect(completions(index, ...at("big(M) :- sto|(M, T)"))[0]!.snippet).toBe("stock_trade");
    // An empty prefix lists everything; the vocabulary sorts ahead of bare program predicates.
    expect(labels("x(A) :- |").slice(0, 3).sort()).toEqual(["cvss", "stock_trade", "ultimate_parent"]);
    expect(labels("x(A) :- |")).toContain("owned_by");
  });

  it("offers nothing in a comment or a string", () => {
    expect(labels("# sto|")).toEqual([]);
    expect(labels('x(A) :- leak(A, "sto|')).toEqual([]);
    expect(labels("x(A). # done\nsto|")).toEqual(["stock_trade"]);
  });

  it("offers variables in arguments: the position's own name first, then the rule's", () => {
    expect(labels("big(M, T) :- stock_trade(M, |")).toEqual(["Ticker", "M", "T"]);
    expect(labels("big(M, T) :- stock_trade(|")).toEqual(["Member", "M", "T"]);
    // Only this clause's variables, and not the word being typed.
    expect(labels("a(X, Y) :- b(X, Y).\nbig(Mem, T) :- cvss(T, S), owned_by(M|")).toEqual(["Mem"]);
    // A name already bound in the rule is offered once, first.
    expect(labels("big(Ticker) :- stock_trade(M, |")).toEqual(["Ticker", "M"]);
    // A capital outside any atom is a variable too (a comparison).
    expect(labels("c(P, Q) :- ultimate_parent(C, P), ultimate_parent(C, Q), P != Q|")).toEqual(["Q"]);
    // Commas inside a list do not move the argument on.
    expect(labels("big(M) :- stock_trade([a, b], |")).toEqual(["Ticker", "M"]);
  });

  it("puts the open file's predicates first, keeping the vocabulary's argument names", () => {
    const text = "Decl heavy_trader(Who, Count).\nstock_trade(M, T, S, D, R, K) :- row(K, T).\n";
    const local = withDocument(index, text);
    expect(local.get("heavy_trader")).toMatchObject({ args: ["Who", "Count"], origin: "this file" });
    expect(local.get("stock_trade")!.args[0]).toBe("Member");
    expect(labels("x(A) :- hea|", local)).toEqual(["heavy_trader"]);
    expect(index.has("heavy_trader")).toBe(false);
  });

  it("shows the signature and the active argument", () => {
    const sig = signatureAt(index, ...at("big(M) :- stock_trade(M, T, |"))!;
    expect(sig.label).toBe("stock_trade(Member, Ticker, Side, Date, Range, Record)");
    expect(sig.active).toBe(2);
    expect(sig.label.slice(...sig.parameters[2]!)).toBe("Side");
    expect(sig.notes[2]).toBe("trade_side");
    // Inside a built-in call, the enclosing known predicate is not claimed.
    expect(signatureAt(index, ...at("u(C) :- cvss(C, S), :float:ge(S, |"))).toBeUndefined();
    expect(signatureAt(index, ...at("u(C) :- cvss(C, S). |"))).toBeUndefined();
    expect(signatureAt(index, ...at("# cvss(C, |"))).toBeUndefined();
    // Past the last argument the last stays active.
    expect(signatureAt(index, ...at("u(C) :- cvss(C, S, |"))!.active).toBe(1);
  });

  it("describes the predicate under the cursor", () => {
    const [text, offset] = at("u(C) :- cv|ss(C, S).");
    const h = hoverAt(index, text, offset)!;
    expect(h.signature).toBe("cvss(Id, Score)");
    expect(text.slice(...h.range)).toBe("cvss");
    expect(h.documentation).toContain("a CVE's CVSS base score");
    expect(hoverAt(index, ...at("u(C|) :- cvss(C, S)."))).toBeUndefined();
    expect(hoverAt(index, ...at("# cv|ss"))).toBeUndefined();
  });
});
