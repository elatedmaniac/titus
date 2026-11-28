import { describe, expect, it } from "vitest";
import { describe as describeFilter, toParams } from "../src/model/logQuery";

describe("log query parameters", () => {
  it("emits only allow-listed, validated parameters", () => {
    const p = toParams({ since: "2h", rid: "ab12cd", logger: "discord-bot.agent", level: "WARNING", text: 'say "hi"', limit: 5, direction: "forward" });
    expect([...p.keys()].sort()).toEqual(["direction", "level", "limit", "logger", "rid", "since", "text"]);
    expect(p.get("text")).toBe('say "hi"');
    expect(p.has("query")).toBe(false);
    expect(p.has("selector")).toBe(false);
  });
  it("refuses what the API would refuse", () => {
    expect(() => toParams({ rid: "ZZ" })).toThrow(/rid/);
    expect(() => toParams({ since: "yesterday" })).toThrow(/since/);
    expect(() => toParams({ logger: "a b" })).toThrow(/logger/);
    expect(() => toParams({ text: "x".repeat(201) })).toThrow(/text/);
    expect(() => toParams({ text: "a\nb" })).toThrow(/text/);
    expect(() => toParams({ limit: 0 })).toThrow(/limit/);
    expect(() => toParams({ limit: 501 })).toThrow(/limit/);
    expect(() => toParams({ level: "LOUD" as never })).toThrow(/level/);
  });
  it("omits empty filters and describes them", () => {
    expect([...toParams({}).keys()]).toEqual([]);
    expect(describeFilter({})).toContain("no filters");
    expect(describeFilter({ rid: "abcdef", level: "ERROR" })).toBe("rid=abcdef level=ERROR");
  });
});
