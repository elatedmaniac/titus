import { describe, expect, it } from "vitest";
import { formatMs, isBusy, pendingApprovals, reviewLine, summaryLabel, timeline } from "../src/model/trace";
import type { Trace, TraceSummary } from "../src/types";
import fixture from "./fixtures/trace.json";

const trace = fixture as unknown as Trace;

describe("trace model", () => {
  it("orders the timeline by seq and flags slow calls", () => {
    const rows = timeline({ ...trace, tools: [...trace.tools].reverse() });
    expect(rows.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(rows.map((r) => r.ms)).toEqual(["812 ms", "12.3 s", "1m 5s"]);
    expect(rows.map((r) => r.slow)).toEqual([false, true, true]);
  });
  it("formats durations", () => {
    expect(formatMs(3)).toBe("3 ms");
    expect(formatMs(1500)).toBe("1.5 s");
    expect(formatMs(65_000)).toBe("1m 5s");
  });
  it("finds the approvals still waiting", () => {
    expect(pendingApprovals(trace).map((a) => a.id)).toEqual(["int-2"]);
  });
  it("summarises the review", () => {
    expect(reviewLine(trace)).toBe("3 proved · 1 contradicted · 1 unsupported · revised");
    expect(reviewLine({ ...trace, review: null, finished: null })).toBe("not checked yet");
    expect(reviewLine({ ...trace, review: null, finished: "2026-11-02T03:40:00+00:00" })).toBe("no claim check");
  });
  it("labels a summary and knows a busy state", () => {
    const summary: TraceSummary = { ...trace, tool_count: 3, approval_count: 2 } as TraceSummary;
    expect(summaryLabel(summary)).toBe("abcdef12 · 11-02 03:36 · api:dbg · awaiting_approval · 3 tools");
    expect(isBusy("awaiting_approval")).toBe(true);
    expect(isBusy("done")).toBe(false);
  });
});
