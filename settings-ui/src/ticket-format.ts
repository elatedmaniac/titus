// Pure text helpers for the tickets page: no DOM, so they are unit tested (test/ticket-format.test.ts).

export interface Question { id: string; text: string; answer_type?: string; options?: string[]; to?: string[]; milestone?: string; blocks?: string; default?: string; at?: string; by?: string; ticket?: string; summary?: string }
export interface Feedback { id: string; category: string; text?: string; by?: string; at?: string; target?: { rid?: string; claim?: number; milestone?: string; seq?: number } }
export interface UnreadComment { id: string; text?: string; by?: string; at?: string; target?: Feedback["target"] }
export interface FileEntry { sha256: string; name?: string; size?: number; state?: string; analysis?: string; declared?: string; expires?: string; at?: string; parent?: string }
export interface TicketEvent { seq: number; kind: string; at: string; actor: string; payload: Record<string, unknown> }

export function statusLabel(t: { status?: string | null; close_proposed_at?: string | null }): string {
  const status = t.status ?? "";
  if (t.close_proposed_at && status !== "done") return "close proposed";
  return status === "done" ? "closed" : status;
}

export function sizeLabel(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes)) return "";
  if (bytes < 1000) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let n = bytes / 1000;
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i += 1; }
  return `${n.toFixed(1)} ${units[i]}`;
}

/** An ISO timestamp as "2026-11-10 11:00" in UTC; empty for a missing or unreadable one. */
export function whenLabel(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toISOString().slice(0, 16).replace("T", " ");
}

export function howToAnswer(q: Question): string {
  switch (q.answer_type) {
    case "choice": return `Choose one: ${(q.options ?? []).join(" | ")}`;
    case "yes_no": return "Answer yes or no";
    case "number": return "Answer with a number";
    case "file": return "Answer with a file";
    default: return "Answer in your own words";
  }
}

export const FEEDBACK_CATEGORIES: ReadonlyArray<readonly [string, string]> = [
  ["wrong_fact", "A fact is wrong"],
  ["missing", "Something is missing"],
  ["wrong_approach", "Wrong approach"],
  ["unclear", "Unclear"],
  ["good", "This was good"],
];

export type AnswerInput = { kind: "value"; raw: string } | { kind: "other"; raw: string };
/** What the answer form holds, as the API's answer body; an error string when it cannot be sent. */
export function answerBody(q: Question, input: AnswerInput, note: string): { question: string; note?: string; value?: string | number | boolean; other?: string } | string {
  const raw = input.raw.trim();
  const extra = note.trim() ? { note: note.trim() } : {};
  if (input.kind === "other") return raw ? { question: q.id, other: raw, ...extra } : "Write your answer first.";
  switch (q.answer_type) {
    case "choice": return (q.options ?? []).includes(raw) ? { question: q.id, value: raw, ...extra } : "Choose one of the options.";
    case "yes_no": return raw === "yes" || raw === "no" ? { question: q.id, value: raw === "yes", ...extra } : "Choose yes or no.";
    case "number": return raw !== "" && Number.isFinite(Number(raw)) ? { question: q.id, value: Number(raw), ...extra } : "Enter a number.";
    default: return raw ? { question: q.id, value: raw, ...extra } : "Write your answer first.";
  }
}

export const DECLARED_KINDS: ReadonlyArray<readonly [string, string]> = [
  ["", "Not sure"], ["executable", "Executable or library"], ["firmware", "Firmware image"], ["disk_image", "Disk image"],
  ["memory_dump", "Memory dump"], ["archive", "Archive"], ["capture", "Network capture"], ["other", "Something else"],
];

export const ANALYSIS_LIMIT = 1024 ** 3;

/** What the code analysis of a file is doing, in words. */
export function analysisLabel(a: { state: string; error?: string; why?: string } | undefined, size: number | undefined): string {
  if (size !== undefined && size > ANALYSIS_LIMIT) return "Too large for code analysis (1 GiB at most). Extract the program you need from it and analyse that.";
  switch (a?.state) {
    case "running": return "Code analysis is running. A small program takes minutes, a large one up to an hour.";
    case "ready": return "Code analysis is ready. Ask the agent about this file in the ticket's thread.";
    case "failed": return `Code analysis failed${a.error ? `: ${a.error}` : "."}`;
    case "replaced": return "Another file was analysed since, so this one's analysis was dropped. Start it again to read its code.";
    case "unavailable": return a.why ?? "Code analysis is not available for this file.";
    default: return "Its code has not been analysed.";
  }
}

/** Entropy 0..8 as one of nine steps, for the map's shading. */
export function entropyStep(value: number): number {
  return Math.max(0, Math.min(8, Math.round(value)));
}

/** "37% · 5.3 GB of 14.3 GB". */
export function progressLabel(sent: number, size: number): string {
  const share = size > 0 ? Math.floor((sent / size) * 100) : 0;
  return `${share}% · ${sizeLabel(sent)} of ${sizeLabel(size)}`;
}

/** The key a half-sent upload is remembered under, so choosing the same file again resumes it. */
export function resumeKey(ticket: string, file: { name: string; size: number; lastModified: number }): string {
  return `vulkan-upload:${ticket}:${file.size}:${file.lastModified}:${file.name}`;
}

/** The claim number in a verdict's id ("c4" -> 4), or undefined. */
export function claimIndex(id: string): number | undefined {
  const found = /^c(\d{1,3})$/.exec(id);
  return found ? Number(found[1]) : undefined;
}

/** What the bot says about a turn in progress on a ticket (`GET /api/tickets/{ref}`). */
export interface Activity { running: boolean; since: string | null; reading: string[] }
export interface NowLine { tone: "live" | "wait" | "idle"; text: string }

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** What is happening on a ticket and what it waits on, the live line first. */
export function nowLines(t: {
  activity?: Activity | null; goal_state?: string | null; questions: number; unread: number;
  last_turn?: string | null; status?: string | null; close_proposed_at?: string | null;
}): NowLine[] {
  const out: NowLine[] = [];
  const a = t.activity;
  if (a?.running) {
    const reading = a.reading.length ? ` It has been shown ${a.reading.join(", ")}.` : "";
    out.push({ tone: "live", text: `The agent is working on this ticket now${a.since ? ` (since ${whenLabel(a.since)} UTC)` : ""}.${reading}` });
  } else {
    const last = whenLabel(t.last_turn);
    out.push({ tone: "idle", text: last ? `The agent is not working on this ticket. Its last turn finished ${last} UTC.` : "The agent is not working on this ticket and has not finished a turn on it." });
  }
  if (t.questions) out.push({ tone: "wait", text: `Waiting on a person: ${plural(t.questions, "open question", "open questions")}, under Open questions.` });
  if (t.goal_state === "planning") out.push({ tone: "wait", text: "Waiting on the owner: the goal's plan is a draft until they approve it, here under Milestones or in Discord. No milestone runs before that." });
  if (t.goal_state === "completion_proposed") out.push({ tone: "wait", text: "Waiting on the owner: the agent proposed the goal as complete." });
  if (t.goal_state === "ready" && !a?.running) out.push({ tone: "idle", text: "The goal's plan is approved and no run is in progress." });
  if (t.close_proposed_at && t.status !== "done") out.push({ tone: "wait", text: "Waiting on the owner or an admin: a close was proposed." });
  if (t.unread && !a?.running) out.push({ tone: "wait", text: `${plural(t.unread, "comment or feedback item has", "comments and feedback items have")} not been read. The agent reads them when its next turn starts. Posting one starts a turn only when you own a goal on this ticket that is running unattended.` });
  return out;
}

/** What approving a plan started, from the approve reply. */
export function approvedNote(unattended: boolean): string {
  return unattended
    ? "Approved the plan. The bot starts on milestone 1 shortly and reports in your Discord DMs."
    : "Approved the plan. This ticket was not opened in a Discord thread, so the bot does not run it unattended: a milestone is worked when a turn is asked on the ticket.";
}

/** A goal's status as the page shows it: a word, a colour, and one line on what it means. */
export interface GoalBadge { label: string; tone: "live" | "wait" | "stuck" | "idle" | "done"; text: string }

const GOAL_BADGES: Record<string, GoalBadge> = {
  draft: { label: "Draft", tone: "wait", text: "The plan waits for the owner's approval. No milestone runs before that." },
  working: { label: "Working", tone: "live", text: "A run is in progress, or the bot starts the next one on its own." },
  stuck: { label: "Stuck", tone: "stuck", text: "A milestone or the ticket is blocked. It needs an answer, or the blocker cleared, before a run can start." },
  stopped: { label: "Stopped", tone: "idle", text: "No unattended runs. A milestone is worked only when a turn is asked on the ticket." },
  review: { label: "Review", tone: "wait", text: "The agent proposed the goal as complete. It waits on the owner to close the ticket or say what is missing." },
  done: { label: "Done", tone: "done", text: "The ticket is closed." },
  cancelled: { label: "Cancelled", tone: "idle", text: "The goal was cancelled." },
};

/** The badge for a `goal_status` from the API, or null for a ticket with no goal (or a
 *  status this page does not know). `note` is the bot's reason for a stopped goal. */
export function goalBadge(status: string | null | undefined, note?: string | null): GoalBadge | null {
  const badge = status && Object.hasOwn(GOAL_BADGES, status) ? GOAL_BADGES[status] : undefined;
  if (!badge) return null;
  return note && status === "stopped" ? { ...badge, text: `${note} A milestone is worked only when a turn is asked on the ticket, or after \`/goal start\` in Discord.` } : badge;
}

/** What a goal in the inbox waits on its owner for. */
export function goalWait(state: string): string {
  return state === "planning"
    ? "The plan is a draft; no milestone runs until you approve it. Open the ticket to read the milestones first."
    : "The agent proposed the goal as complete. Review the work, then close the ticket or say what is missing.";
}

/** Which turn read each feedback item or comment and when, from `feedback_consumed` events. */
export function readIndex(events: TicketEvent[], into: Map<string, { rid: string; at: string }> = new Map()): Map<string, { rid: string; at: string }> {
  for (const e of events) {
    if (e.kind !== "feedback_consumed" || !Array.isArray(e.payload["ids"])) continue;
    for (const id of e.payload["ids"] as unknown[]) {
      if (typeof id === "string" && !into.has(id)) into.set(id, { rid: typeof e.payload["rid"] === "string" ? (e.payload["rid"] as string) : "", at: e.at });
    }
  }
  return into;
}

/** Whether the agent has seen a feedback or comment event; empty for every other kind. */
export function readState(e: TicketEvent, unread: ReadonlySet<string>, read: ReadonlyMap<string, { rid: string; at: string }>, reading: readonly string[]): { seen: "yes" | "no" | "now"; text: string } | null {
  if (e.kind !== "feedback" && e.kind !== "comment") return null;
  const id = typeof e.payload["id"] === "string" ? (e.payload["id"] as string) : "";
  if (reading.includes(id)) return { seen: "now", text: "The agent is reading this now." };
  if (unread.has(id)) return { seen: "no", text: "Not read by the agent yet." };
  const by = read.get(id);
  if (!by) return { seen: "yes", text: "Read by the agent." };
  return { seen: "yes", text: `Read by the agent ${whenLabel(by.at)} UTC${by.rid ? `, in turn ${by.rid.slice(0, 8)}` : ""}.` };
}

export function feedbackTarget(f: { target?: Feedback["target"] }): string {
  const t = f.target ?? {};
  const parts: string[] = [];
  if (t.milestone) parts.push(`milestone ${t.milestone}`);
  if (t.rid) parts.push(`turn ${t.rid}${t.claim !== undefined ? `, claim ${t.claim}` : ""}`);
  if (t.seq !== undefined) parts.push(`event #${t.seq}`);
  return parts.join("; ");
}

const str = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "" : String(v));

/** One event as a sentence, in the event's own terms. */
export function eventSummary(e: TicketEvent): string {
  const p = e.payload ?? {};
  switch (e.kind) {
    case "opened": return str(p["summary"]);
    case "turn": {
      const tools = Array.isArray(p["tools"]) ? (p["tools"] as Array<Record<string, unknown>>) : [];
      const failed = tools.filter((t) => str(t["outcome"]) !== "ok").length;
      const ran = tools.length ? `${tools.length} tool call${tools.length === 1 ? "" : "s"}${failed ? `, ${failed} not ok` : ""}` : "no tool calls";
      return `Agent turn on ${str(p["surface"])}: ${ran}, stop ${str(p["stop"]) || "unknown"}`;
    }
    case "question": return `${str(p["id"])}: ${str(p["text"])}`;
    case "answer": return `${str(p["question"])} answered: ${str(p["value"])}${p["note"] ? ` (${str(p["note"])})` : ""}`;
    case "file": return [
      str(p["name"]) || str(p["sha256"]).slice(0, 12),
      str(p["state"]),
      p["analysis"] ? `code ${str(p["analysis"])}` : "",
    ].filter(Boolean).join(" ") + (typeof p["size"] === "number" ? `, ${sizeLabel(p["size"] as number)}` : "");
    case "approval": return `${str(p["tool"])} ${str(p["decision"])}${p["reason"] ? `: ${str(p["reason"])}` : ""}`;
    case "feedback": return `${str(p["id"])} ${str(p["category"]).replace("_", " ")}: ${str(p["text"]) || "(no text)"}`;
    case "comment": {
      const on = feedbackTarget({ target: p["target"] as Feedback["target"] });
      return `${on ? `on ${on}: ` : ""}${str(p["text"])}`;
    }
    case "feedback_consumed": return `${(Array.isArray(p["ids"]) ? (p["ids"] as unknown[]).map(str) : []).join(", ")} read by turn ${str(p["rid"])}`;
    case "checkpoint": return str(p["completed"]) || str(p["current_state"]) || "handoff";
    case "auto_trace": return str(p["completed"]) || "automatic trace";
    case "goal_state": return `Goal ${str(p["state"])}`;
    case "close_proposed": return str(p["outcome"]);
    case "closed": return str(p["reason"]) || "closed";
    case "attached": return `thread ${str(p["thread"])} attached`;
    default: return str(p["text"]) || str(p["reason"]);
  }
}

const KIND_LABELS: Record<string, string> = {
  opened: "Opened", note: "Note", decision: "Decision", finding: "Finding", blocker: "Blocker", unblocked: "Unblocked",
  amended: "Amended", attached: "Thread", checkpoint: "Handoff", auto_trace: "Trace", close_proposed: "Close proposed",
  closed: "Closed", reopened: "Reopened", goal_state: "Goal", turn: "Turn", question: "Question", answer: "Answer",
  file: "File", approval: "Approval", feedback: "Feedback", feedback_consumed: "Feedback read", comment: "Comment", imported_legacy: "Imported",
};
export function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? kind;
}

/** Parse the page's hash route: "#/", "#/tickets?status=all&q=x", "#/t/TKT-0001". */
export type Route = { view: "inbox" } | { view: "goals" } | { view: "approvals" } | { view: "list"; status: string; q: string } | { view: "ticket"; ref: string };
export function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [path = "", query = ""] = raw.split("?");
  const ticket = /^t\/((?:TKT|WI)-\d{1,9})$/i.exec(path);
  if (ticket) return { view: "ticket", ref: (ticket[1] ?? "").toUpperCase() };
  if (path === "tickets") {
    const params = new URLSearchParams(query);
    const status = params.get("status") ?? "open";
    return { view: "list", status: ["open", "proposed", "all"].includes(status) ? status : "open", q: (params.get("q") ?? "").slice(0, 300) };
  }
  if (path === "goals" || path === "approvals") return { view: path };
  return { view: "inbox" };
}

/** A navigation tab's text: its name, with how many things wait there when any do. */
export function tabLabel(name: string, waiting: number): string {
  return waiting > 0 ? `${name} (${waiting})` : name;
}
