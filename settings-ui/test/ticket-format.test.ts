import { describe, expect, it } from "vitest";
import { approvedNote, tabLabel, goalBadge, goalWait, analysisLabel, answerBody, claimIndex, entropyStep, progressLabel, resumeKey, eventSummary, feedbackTarget, howToAnswer, kindLabel, nowLines, parseRoute, readIndex, readState, sizeLabel, statusLabel, whenLabel } from "../src/ticket-format";

describe("ticket text helpers", () => {
  it("names a ticket's state the way a person would", () => {
    expect(statusLabel({ status: "open" })).toBe("open");
    expect(statusLabel({ status: "blocked", close_proposed_at: "2026-11-09T08:00:00+00:00" })).toBe("close proposed");
    expect(statusLabel({ status: "done", close_proposed_at: "x" })).toBe("closed");
  });
  it("sizes files up to the 15 GB ceiling", () => {
    expect(sizeLabel(512)).toBe("512 B");
    expect(sizeLabel(4096)).toBe("4.1 KB");
    expect(sizeLabel(15_000_000_000)).toBe("15.0 GB");
    expect(sizeLabel(undefined)).toBe("");
  });
  it("shows times in UTC and tolerates bad ones", () => {
    expect(whenLabel("2026-11-10T11:00:30+00:00")).toBe("2026-11-10 11:00");
    expect(whenLabel("not a time")).toBe("");
    expect(whenLabel(null)).toBe("");
  });
  it("says how each kind of question is answered", () => {
    expect(howToAnswer({ id: "q1", text: "x", answer_type: "choice", options: ["a", "b"] })).toBe("Choose one: a | b");
    expect(howToAnswer({ id: "q1", text: "x", answer_type: "yes_no" })).toBe("Answer yes or no");
    expect(howToAnswer({ id: "q1", text: "x" })).toBe("Answer in your own words");
  });
  it("names what feedback is about", () => {
    expect(feedbackTarget({ id: "f1", category: "wrong_fact", target: { rid: "7c1e", claim: 4 } })).toBe("turn 7c1e, claim 4");
    expect(feedbackTarget({ id: "f2", category: "missing", target: { milestone: "m2" } })).toBe("milestone m2");
    expect(feedbackTarget({ id: "f3", category: "good", target: { seq: 0 } })).toBe("event #0");
  });
  it("summarizes each event kind", () => {
    const at = "2026-11-10T11:00:00+00:00";
    const ev = (kind: string, payload: Record<string, unknown>) => eventSummary({ seq: 1, kind, at, actor: "a", payload });
    expect(ev("turn", { surface: "discord", stop: "end_turn", tools: [{ name: "a", outcome: "ok" }, { name: "b", outcome: "error" }] })).toBe("Agent turn on discord: 2 tool calls, 1 not ok, stop end_turn");
    expect(ev("turn", { surface: "goal" })).toBe("Agent turn on goal: no tool calls, stop unknown");
    expect(ev("answer", { question: "q1", value: true, note: "sure" })).toBe("q1 answered: true (sure)");
    expect(ev("file", { name: "disk.img", state: "triaged", size: 15_000_000_000 })).toBe("disk.img triaged, 15.0 GB");
    expect(ev("file", { sha256: "ab".repeat(32), analysis: "failed" })).toBe("abababababab code failed");
    expect(ev("approval", { tool: "binary_open", decision: "declined", reason: "wrong file" })).toBe("binary_open declined: wrong file");
    expect(ev("feedback", { id: "f1", category: "wrong_fact", text: "Not the loader." })).toBe("f1 wrong fact: Not the loader.");
    expect(ev("feedback_consumed", { ids: ["f1", "f2"], rid: "8d2f" })).toBe("f1, f2 read by turn 8d2f");
    expect(ev("comment", { id: "c1", text: "Scope looks right." })).toBe("Scope looks right.");
    expect(ev("comment", { id: "c2", target: { milestone: "m2" }, text: "Blocked on access." })).toBe("on milestone m2: Blocked on access.");
    expect(ev("comment", { id: "c3", target: { seq: 4 }, text: "Why?" })).toBe("on event #4: Why?");
    expect(kindLabel("comment")).toBe("Comment");
    expect(ev("note", { text: "plain" })).toBe("plain");
    expect(ev("mystery", {})).toBe("");
    expect(kindLabel("auto_trace")).toBe("Trace");
    expect(kindLabel("mystery")).toBe("mystery");
  });
  it("turns the answer form into the typed answer the question wants", () => {
    const choice = { id: "q1", text: "x", answer_type: "choice", options: ["packed", "unpacked"] };
    expect(answerBody(choice, { kind: "value", raw: "unpacked" }, " known packer ")).toEqual({ question: "q1", value: "unpacked", note: "known packer" });
    expect(answerBody(choice, { kind: "value", raw: "both" }, "")).toBe("Choose one of the options.");
    expect(answerBody(choice, { kind: "other", raw: " try both " }, "")).toEqual({ question: "q1", other: "try both" });
    expect(answerBody(choice, { kind: "other", raw: "  " }, "")).toBe("Write your answer first.");
    const yesNo = { id: "q2", text: "x", answer_type: "yes_no" };
    expect(answerBody(yesNo, { kind: "value", raw: "no" }, "")).toEqual({ question: "q2", value: false });
    expect(answerBody(yesNo, { kind: "value", raw: "" }, "")).toBe("Choose yes or no.");
    const number = { id: "q3", text: "x", answer_type: "number" };
    expect(answerBody(number, { kind: "value", raw: "2.5" }, "")).toEqual({ question: "q3", value: 2.5 });
    expect(answerBody(number, { kind: "value", raw: "many" }, "")).toBe("Enter a number.");
    expect(answerBody({ id: "q4", text: "x" }, { kind: "value", raw: "because" }, "")).toEqual({ question: "q4", value: "because" });
  });
  it("words an upload's progress and remembers it by file", () => {
    expect(progressLabel(5_300_000_000, 14_300_000_000)).toBe("37% · 5.3 GB of 14.3 GB");
    expect(progressLabel(0, 0)).toBe("0% · 0 B of 0 B");
    expect(resumeKey("TKT-0031", { name: "fw.bin", size: 9, lastModified: 7 })).toBe("vulkan-upload:TKT-0031:9:7:fw.bin");
    expect([0, 3.4, 7.96, 9].map(entropyStep)).toEqual([0, 3, 8, 8]);
  });
  it("says where code analysis stands", () => {
    expect(analysisLabel({ state: "absent" }, 5000)).toBe("Its code has not been analysed.");
    expect(analysisLabel({ state: "failed", error: "out of memory" }, 5000)).toBe("Code analysis failed: out of memory");
    expect(analysisLabel({ state: "ready" }, 2 * 1024 ** 3)).toMatch(/^Too large for code analysis/);
    expect(analysisLabel({ state: "replaced" }, 5000)).toMatch(/Start it again/);
  });
  it("reads a claim's number from its id", () => {
    expect(claimIndex("c4")).toBe(4);
    expect(claimIndex("claim")).toBeUndefined();
  });
  it("routes by hash and refuses anything that is not a ticket ref", () => {
    expect(parseRoute("")).toEqual({ view: "inbox" });
    expect(parseRoute("#/")).toEqual({ view: "inbox" });
    expect(parseRoute("#/tickets?status=all&q=disk.img")).toEqual({ view: "list", status: "all", q: "disk.img" });
    expect(parseRoute("#/tickets?status=nonsense")).toEqual({ view: "list", status: "open", q: "" });
    expect(parseRoute("#/t/tkt-0007")).toEqual({ view: "ticket", ref: "TKT-0007" });
    expect(parseRoute("#/t/../../api/keys")).toEqual({ view: "inbox" });
    expect(parseRoute("#/goals")).toEqual({ view: "goals" });
    expect(parseRoute("#/approvals")).toEqual({ view: "approvals" });
    expect(tabLabel("Goals", 0)).toBe("Goals");
    expect(tabLabel("Approvals", 2)).toBe("Approvals (2)");
  });
});

describe("what is happening on a ticket", () => {
  const idle = { questions: 0, unread: 0, status: "open" };
  it("says the agent is running, since when, and what it was shown", () => {
    const lines = nowLines({ ...idle, unread: 2, activity: { running: true, since: "2026-11-18T07:12:00+00:00", reading: ["f1", "f2"] } });
    expect(lines).toEqual([{ tone: "live", text: "The agent is working on this ticket now (since 2026-11-18 07:12 UTC). It has been shown f1, f2." }]);
  });
  it("says when nothing is running and when the last turn finished", () => {
    expect(nowLines({ ...idle, last_turn: "2026-11-18T06:33:23+00:00" })[0]).toEqual({ tone: "idle", text: "The agent is not working on this ticket. Its last turn finished 2026-11-18 06:33 UTC." });
    expect(nowLines(idle)[0]?.text).toBe("The agent is not working on this ticket and has not finished a turn on it.");
    expect(nowLines({ ...idle, activity: { running: false, since: null, reading: [] } })).toHaveLength(1);
  });
  it("says what a goal in the inbox waits on", () => {
    expect(goalWait("planning").startsWith("The plan is a draft;")).toBe(true);
    expect(approvedNote(true)).toContain("starts on milestone 1");
    expect(approvedNote(false)).toContain("not opened in a Discord thread");
    expect(goalWait("completion_proposed").startsWith("The agent proposed the goal as complete.")).toBe(true);
  });
  it("names a goal's status and says what it means", () => {
    expect(["draft", "working", "stuck", "stopped", "review", "done", "cancelled"].map((s) => goalBadge(s)?.label))
      .toEqual(["Draft", "Working", "Stuck", "Stopped", "Review", "Done", "Cancelled"]);
    expect(goalBadge("stuck")?.tone).toBe("stuck");
    expect(goalBadge("stopped")?.text.startsWith("No unattended runs.")).toBe(true);
    // The bot's reason replaces the general line for a stopped goal only.
    expect(goalBadge("stopped", "It reached its cap of 24 unattended runs.")?.text.startsWith("It reached its cap of 24 unattended runs. A milestone is worked only when")).toBe(true);
    expect(goalBadge("working", "ignored")?.text).toBe(goalBadge("working")?.text);
    // No goal, or a status from a newer server: no badge, the caller shows the plain state.
    expect(goalBadge(null)).toBeNull();
    expect(goalBadge("constructor")).toBeNull();
    expect(goalBadge("something-new")).toBeNull();
  });
  it("lists what waits on a person", () => {
    const texts = nowLines({ questions: 1, unread: 1, goal_state: "planning", status: "open", close_proposed_at: "2026-11-18T08:00:00+00:00" }).map((l) => l.text);
    expect(texts.slice(1)).toEqual([
      "Waiting on a person: 1 open question, under Open questions.",
      "Waiting on the owner: the goal's plan is a draft until they approve it, here under Milestones or in Discord. No milestone runs before that.",
      "Waiting on the owner or an admin: a close was proposed.",
      "1 comment or feedback item has not been read. The agent reads them when its next turn starts. Posting one starts a turn only when you own a goal on this ticket that is running unattended.",
    ]);
    expect(nowLines({ ...idle, unread: 3 })[1]?.text.startsWith("3 comments and feedback items have not been read.")).toBe(true);
    expect(nowLines({ ...idle, unread: 1 })[1]?.text.startsWith("1 comment or feedback item has not been read.")).toBe(true);
    expect(nowLines({ ...idle, status: "done", close_proposed_at: "x" })).toHaveLength(1);
    expect(nowLines({ ...idle, goal_state: "ready" })[1]?.text).toBe("The goal's plan is approved and no run is in progress.");
  });
});

describe("whether the agent has seen an event", () => {
  const event = (kind: string, payload: Record<string, unknown>, seq = 1) => ({ seq, kind, at: "2026-11-18T07:20:00+00:00", actor: "a", payload });
  const read = readIndex([
    event("feedback_consumed", { ids: ["f1", "f2"], rid: "91c711c9dd2744c796b9715b81cd9b5b" }, 9),
    event("feedback_consumed", { ids: ["f1"], rid: "later" }, 8),
    event("turn", { rid: "x" }, 7),
  ]);
  it("indexes which turn read each piece of feedback, first reader kept", () => {
    expect(read.get("f1")).toEqual({ rid: "91c711c9dd2744c796b9715b81cd9b5b", at: "2026-11-18T07:20:00+00:00" });
    expect([...read.keys()]).toEqual(["f1", "f2"]);
  });
  it("says read, unread or being read, for feedback and comments alike", () => {
    const fb = (id: string) => event("feedback", { id, category: "missing" });
    expect(readState(fb("f1"), new Set(), read, [])).toEqual({ seen: "yes", text: "Read by the agent 2026-11-18 07:20 UTC, in turn 91c711c9." });
    expect(readState(fb("f3"), new Set(["f3"]), read, [])).toEqual({ seen: "no", text: "Not read by the agent yet." });
    expect(readState(fb("f3"), new Set(["f3"]), read, ["f3"])).toEqual({ seen: "now", text: "The agent is reading this now." });
    // Read, but the event that read it is on a page not loaded: no time is invented.
    expect(readState(fb("f4"), new Set(), read, [])).toEqual({ seen: "yes", text: "Read by the agent." });
    const comment = event("comment", { id: "c1", text: "hi" });
    expect(readState(comment, new Set(["c1"]), read, [])).toEqual({ seen: "no", text: "Not read by the agent yet." });
    expect(readState(comment, new Set(["c1"]), read, ["c1"])).toEqual({ seen: "now", text: "The agent is reading this now." });
    expect(readState(comment, new Set(), new Map([["c1", { rid: "91c711c9aa", at: "2026-11-18T07:20:00+00:00" }]]), [])).toEqual({ seen: "yes", text: "Read by the agent 2026-11-18 07:20 UTC, in turn 91c711c9." });
    expect(readState(event("turn", { rid: "x" }), new Set(), read, [])).toBeNull();
  });
});
