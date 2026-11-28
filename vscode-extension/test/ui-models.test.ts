import { describe, expect, it } from "vitest";
import { parseInline, parseMarkdown } from "../src/model/markdown";
import { append, checkedCounts, hasAnswer, type Message } from "../src/model/transcript";
import { MIN_WIDTH, toolHue, totalMs, waterfall } from "../src/model/waterfall";

describe("markdown tokens", () => {
  it("reads blocks the bot writes", () => {
    const src = [
      "## Red Cross",
      "Revenue was **$3,217,077,611** in `2023` (P56).",
      "continued line",
      "",
      "- one",
      "2. two",
      "> quoted",
      "```python",
      "print('<b>')",
      "```",
      "-# 🔎 checked: 5 proved from tool facts",
    ].join("\n");
    const b = parseMarkdown(src);
    expect(b.map((x) => x.t)).toEqual(["h", "p", "li", "li", "quote", "code", "meta"]);
    expect(b[1]).toEqual({
      t: "p",
      inl: [
        { t: "text", v: "Revenue was " },
        { t: "bold", v: "$3,217,077,611" },
        { t: "text", v: " in " },
        { t: "code", v: "2023" },
        { t: "text", v: " (P56). continued line" },
      ],
    });
    expect(b[5]).toEqual({ t: "code", lang: "python", v: "print('<b>')" });
    expect(b[3]).toMatchObject({ t: "li", ordered: true });
  });
  it("only makes http(s) links", () => {
    expect(parseInline("[x](https://a.b/c) [y](javascript:alert(1))")).toEqual([
      { t: "link", v: "x", href: "https://a.b/c" },
      { t: "text", v: " [y](javascript:alert(1))" },
    ]);
  });
  it("keeps markup as text", () => {
    expect(parseMarkdown("<img src=x onerror=alert(1)>")).toEqual([{ t: "p", inl: [{ t: "text", v: "<img src=x onerror=alert(1)>" }] }]);
  });
});

describe("waterfall", () => {
  it("places calls by end time minus duration", () => {
    const { bars, spanMs } = waterfall([
      { seq: 2, name: "b", outcome: "ok", ms: 1000, finished: "2026-11-02T00:00:03Z" },
      { seq: 1, name: "a", outcome: "ok", ms: 2000, finished: "2026-11-02T00:00:02Z" },
    ]);
    expect(spanMs).toBe(3000);
    expect(bars.map((b) => [b.name, Math.round(b.left), Math.round(b.width)])).toEqual([
      ["a", 0, 67],
      ["b", 67, 33],
    ]);
  });
  it("lays calls end to end without times, with a minimum width", () => {
    const { bars } = waterfall([
      { seq: 1, name: "a", outcome: "ok", ms: 9990 },
      { seq: 2, name: "b", outcome: "error", ms: 10 },
    ]);
    expect(bars[1]?.left).toBeCloseTo(99.2, 1);
    expect(bars[1]?.width).toBe(MIN_WIDTH);
    expect(waterfall([]).bars).toEqual([]);
  });
  it("gives a tool a stable hue and sums time", () => {
    expect(toolHue("threat_lookup")).toBe(toolHue("threat_lookup"));
    expect(totalMs([{ ms: 5 }, { ms: -1 }, { ms: 7 }])).toBe(12);
  });
});

describe("transcript", () => {
  const at = "2026-11-02T00:00:00Z";
  it("appends, replaces an answer by rid, and caps", () => {
    let t: Message[] = [];
    t = append(t, { role: "user", text: "q", at });
    t = append(t, { role: "agent", text: "a", at, rid: "r1" });
    t = append(t, { role: "agent", text: "a2", at, rid: "r1", tools: [] });
    expect(t.map((m) => m.text)).toEqual(["q", "a2"]);
    expect(hasAnswer(t, "r1")).toBe(true);
    for (let i = 0; i < 10; i++) t = append(t, { role: "user", text: String(i), at }, 5);
    expect(t).toHaveLength(5);
  });
  it("reads the claim-check footer", () => {
    expect(checkedCounts("answer\n-# 🔎 checked: 4 proved from tool facts · 1 not established by the research")).toEqual({ proved: 4, unsupported: 1 });
    expect(checkedCounts("no footer")).toEqual({});
  });
});
