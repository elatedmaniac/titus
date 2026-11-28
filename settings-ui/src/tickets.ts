// The tickets page (docs/ticket-workspace.md, steps 2 and 3): inbox, list and one ticket, with
// answers to the agent's questions, feedback for the agent and comments for people on its
// turns, claims, milestones and timeline events, and closing or reopening the ticket.
// Everything shown comes from /api/tickets and /api/inbox; every server value is a text node.
import { api, ApiError } from "./api";
import { clear, el, notice } from "./dom";
import { approvedNote, goalBadge, goalWait, ANALYSIS_LIMIT, analysisLabel, answerBody, claimIndex, DECLARED_KINDS, entropyStep, eventSummary, FEEDBACK_CATEGORIES, feedbackTarget, howToAnswer, kindLabel, nowLines, parseRoute, progressLabel, readIndex, readState, resumeKey, sizeLabel, statusLabel, whenLabel } from "./ticket-format";
import type { AnswerInput, FileEntry, Question, Route, TicketEvent } from "./ticket-format";
import { drawNav, sectionOf, showCounts } from "./nav";
import { tickets } from "./tickets-api";
import type { AnswerBody, FeedbackTarget, FileDetail, Goal, Inbox, StoredTurn, Ticket, TicketDetail, TicketRow, TriageMember } from "./tickets-api";
import { send, UploadError } from "./upload";

const view = document.getElementById("view")!;
const PAGE = 50;
const REFRESH_MS = 20_000;
let generation = 0; // bumps on every navigation, so a slow reply for an old view is dropped
let refresher: number | undefined;
let canWrite = false; // operators and admins; the control plane decides, this only hides forms
let uploading = false; // a file is being sent: the page must not re-render under it

function fail(what: string, err: unknown): void {
  const msg = err instanceof ApiError ? (err.status === 401 ? "sign in again" : err.message) : err instanceof Error ? err.message : String(err);
  notice(`${what}: ${msg}`, true);
}

function pill(t: { status?: string | null; close_proposed_at?: string | null }): HTMLElement {
  const label = statusLabel(t);
  return el("span", { class: `pill ${label === "close proposed" ? "proposed" : label}` }, [label || "unknown"]);
}

function card(title: string, children: Array<Node | string>, count?: number): HTMLElement {
  return el("section", {}, [el("h2", {}, [count === undefined ? title : `${title} (${count})`]), ...children]);
}

function empty(text: string): HTMLElement {
  return el("p", { class: "empty" }, [text]);
}

function ticketLink(id: string, text?: string): HTMLElement {
  return el("a", { href: `#/t/${encodeURIComponent(id)}` }, [text ?? id]);
}

function questionItem(q: Question, withTicket: boolean, ticket = q.ticket): HTMLElement {
  const lines: Array<Node | string> = [el("div", {}, [el("b", {}, [q.id]), " ", q.text])];
  const facts = [howToAnswer(q)];
  if (q.milestone) facts.push(`milestone ${q.milestone}`);
  if (q.to?.length) facts.push(`asked of ${q.to.join(", ")}`);
  lines.push(el("div", { class: "muted" }, [facts.join(" · ")]));
  if (q.blocks) lines.push(el("div", { class: "muted" }, [`Blocks: ${q.blocks}`]));
  if (q.default) lines.push(el("div", { class: "muted" }, [`Without an answer: ${q.default}`]));
  if (withTicket && q.ticket) lines.push(el("div", {}, [ticketLink(q.ticket), " ", el("span", { class: "muted" }, [q.summary ?? ""])]));
  if (ticket && canWrite) lines.push(answerForm(ticket, q));
  return el("li", {}, lines);
}

/** The form matching a question's answer type, with "in your own words" always available. */
function answerForm(ticket: string, q: Question): HTMLElement {
  const name = `answer-${ticket}-${q.id}`;
  let typed: () => AnswerInput;
  const fields: Array<Node | string> = [];
  const own = el("input", { type: "text", maxlength: "2000", placeholder: "Or answer in your own words", "aria-label": "Answer in your own words" });
  const picked = (): string => fields.flatMap((f) => (f instanceof HTMLElement ? Array.from(f.querySelectorAll<HTMLInputElement>("input[type=radio]")) : [])).find((r) => r.checked)?.value ?? "";
  if (q.answer_type === "choice" || q.answer_type === "yes_no") {
    const options = q.answer_type === "choice" ? (q.options ?? []) : ["yes", "no"];
    fields.push(el("div", { class: "options", role: "radiogroup", "aria-label": q.text }, options.map((o) => el("label", { class: "option" }, [el("input", { type: "radio", name, value: o }), o]))), own);
    typed = () => (own.value.trim() ? { kind: "other", raw: own.value } : { kind: "value", raw: picked() });
  } else if (q.answer_type === "number") {
    const n = el("input", { type: "number", step: "any", "aria-label": "Your answer, a number" });
    fields.push(n, own);
    typed = () => (own.value.trim() ? { kind: "other", raw: own.value } : { kind: "value", raw: n.value });
  } else {
    const t = el("textarea", { rows: "3", maxlength: "2000", "aria-label": "Your answer" });
    fields.push(t);
    typed = () => ({ kind: "value", raw: t.value });
  }
  const note = el("input", { type: "text", maxlength: "1000", placeholder: "Note for the agent (optional)", "aria-label": "Note for the agent" });
  const send = el("button", { type: "submit" }, ["Send answer"]);
  const form = el("form", { class: "answer" }, [...fields, ...(q.answer_type === "text" || !q.answer_type ? [] : [note]), send]);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const body = answerBody(q, typed(), note.value);
    if (typeof body === "string") { notice(body, true); return; }
    send.disabled = true;
    try {
      const done = await tickets.answer(ticket, body as AnswerBody);
      notice(done.resumed ? `Answered ${q.id}. The goal's next run has started.` : `Answered ${q.id}. The agent reads it on its next turn.`);
      await navigate();
    } catch (e) {
      fail("Answer", e);
      send.disabled = false;
    }
  });
  return form;
}

/** A link that opens a small form under itself and closes it again. `build` makes the form;
 * `focus` is the field to start in. Writers only: the control plane decides, this only hides. */
function toggled(label: string, build: () => { form: HTMLElement; focus: HTMLElement }): HTMLElement {
  const wrap = el("span", { class: "fb" });
  if (!canWrite) return wrap;
  const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, [label]);
  let form: HTMLElement | null = null;
  open.addEventListener("click", () => {
    if (form) { form.remove(); form = null; open.setAttribute("aria-expanded", "false"); return; }
    const made = build();
    form = made.form;
    wrap.append(made.form);
    open.setAttribute("aria-expanded", "true");
    made.focus.focus();
  });
  wrap.append(open);
  return wrap;
}

/** Feedback about one thing (a turn, a claim, a milestone, an event): the agent reads it. */
function feedbackControl(ticket: string, target: FeedbackTarget, label: string): HTMLElement {
  return toggled(label, () => {
    const category = el("select", { "aria-label": "What kind of feedback" }, FEEDBACK_CATEGORIES.map(([v, text]) => el("option", { value: v }, [text])));
    const text = el("textarea", { rows: "2", maxlength: "2000", placeholder: "What should change? Say the correction if you know it.", "aria-label": "Feedback" });
    const send = el("button", { type: "submit" }, ["Send feedback"]);
    const made = el("form", { class: "feedback" }, [category, text, send]);
    made.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const said = text.value.trim();
      if (!said && category.value !== "good") { notice("Say what should change.", true); return; }
      send.disabled = true;
      try {
        const done = await tickets.feedback(ticket, { target, category: category.value, ...(said ? { text: said } : {}) });
        notice(`Recorded ${done.feedback.id}. ${readWhen(done.resumed)}`);
        await navigate();
      } catch (e) {
        fail("Feedback", e);
        send.disabled = false;
      }
    });
    return { form: made, focus: text };
  });
}

/** When the agent will read something just posted, from the write's `resumed`. */
const readWhen = (resumed?: boolean) => resumed
  ? "The goal's next run is starting and reads it."
  : "The agent reads it when its next turn on this ticket starts; nothing starts one now.";

/** A comment about the ticket (no target) or one part of it. The agent reads it on its next turn. */
function commentControl(ticket: string, target: FeedbackTarget | null, label: string): HTMLElement {
  return toggled(label, () => {
    const text = el("textarea", { rows: "2", maxlength: "2000", placeholder: "Anything the agent and the people on the ticket should know, such as a reply to something the agent asked in its answer. The agent reads it when its next turn starts.", "aria-label": "Comment" });
    const send = el("button", { type: "submit" }, ["Post comment"]);
    const made = el("form", { class: "feedback comment" }, [text, send]);
    made.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const said = text.value.trim();
      if (!said) { notice("Write the comment first.", true); return; }
      send.disabled = true;
      try {
        const done = await tickets.comment(ticket, { ...(target ? { target } : {}), text: said });
        notice(`Posted comment ${done.comment.id}. ${readWhen(done.resumed)}`);
        await navigate();
      } catch (e) {
        fail("Comment", e);
        send.disabled = false;
      }
    });
    return { form: made, focus: text };
  });
}

/** Close an open ticket, or reopen a closed or blocked one. Only its owner or an admin may;
 * the store says so if not. Reopening needs a reason; closing asks to confirm. */
function statusControl(t: Ticket): HTMLElement {
  const closing = t.status !== "done";
  const reopenable = t.status === "done" || t.status === "blocked";
  const one = (close: boolean) => toggled(close ? "Close this ticket" : "Reopen this ticket", () => {
    const reason = el("input", { type: "text", maxlength: "500", placeholder: close ? "Why it is finished (optional)" : "Why it needs more work (required)", "aria-label": close ? "Reason for closing" : "Reason for reopening" });
    const send = el("button", { type: "submit", class: close ? "danger" : "" }, [close ? `Close ${t.id}` : `Reopen ${t.id}`]);
    const made = el("form", { class: "feedback status" }, [reason, send]);
    made.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const why = reason.value.trim();
      if (!close && why.length < 3) { notice("Say why it is being reopened (3 characters or more).", true); return; }
      send.disabled = true;
      try {
        const done = close ? await tickets.close(t.id, why) : await tickets.reopen(t.id, why);
        notice(close ? `Closed ${done.ticket.id}.` : `Reopened ${done.ticket.id}. Send a message in its thread, or answer here, to continue.`);
        await navigate();
      } catch (e) {
        if (e instanceof ApiError && e.status === 403) notice(`Only ${t.id}'s owner or an admin can ${close ? "close" : "reopen"} it.`, true);
        else fail(close ? "Close" : "Reopen", e);
        send.disabled = false;
      }
    });
    return { form: made, focus: reason };
  });
  return el("p", { class: "actions" }, [
    ...(closing ? [one(true)] : []),
    ...(reopenable ? [one(false)] : []),
    commentControl(t.id, null, "Comment"),
  ]);
}

// ── inbox ─────────────────────────────────────────────────────────────────────

type InboxView = "inbox" | "goals" | "approvals";

/** Approve a drafted plan: one button, for the ticket's owner (the server checks who). */
function approveButton(ticket: string): HTMLElement {
  const go = el("button", { type: "button" }, ["Approve plan"]);
  go.addEventListener("click", async () => {
    go.disabled = true;
    try {
      const done = await tickets.approvePlan(ticket);
      notice(approvedNote(done.unattended));
      await navigate();
    } catch (e) {
      fail("Approve", e);
      go.disabled = false;
    }
  });
  return go;
}

/** A goal's status as a coloured chip; the plain state when the API sent no status. */
function goalChip(t: { goal_state?: string | null; goal_status?: string | null; goal_note?: string }): HTMLElement | null {
  const badge = goalBadge(t.goal_status, t.goal_note);
  if (badge) return el("span", { class: `chip goal ${badge.tone}`, title: badge.text }, [`Goal: ${badge.label}`]);
  return t.goal_state ? el("span", { class: "chip" }, [`goal ${t.goal_state}`]) : null;
}

function renderGoals(data: Inbox): void {
  const goals = data.goals ?? [];
  view.append(card("Goals on your open tickets", [goals.length ? el("ul", { class: "plain" }, goals.map((g) => {
    const chip = goalChip(g);
    const waits = g.waiting ?? true;
    return el("li", {}, [
      el("div", {}, [...(chip ? [chip, " "] : []), ticketLink(g.id), " ", g.summary]),
      el("div", { class: "muted" }, [waits ? goalWait(g.goal_state) : goalBadge(g.goal_status, g.goal_note)?.text ?? ""]),
      ...(canWrite && g.goal_state === "planning" ? [el("p", { class: "actions" }, [approveButton(g.id)])] : []),
    ]);
  })) : empty("You have no goals on open tickets.")], goals.length));
}

function renderApprovals(data: Inbox): void {
  view.append(card("Approvals", [
    data.approvals.length ? el("ul", { class: "plain" }, data.approvals.map((a) => el("li", {}, [
      el("div", {}, [el("b", {}, [a.id]), " ", a.tool ?? ""]),
      el("div", { class: "muted" }, [a.title ?? a.detail ?? ""]),
    ]))) : empty("No approval is waiting on you."),
    ...(data.approvals.length ? [el("p", { class: "muted" }, ["Decide these in Discord with /approvals."])] : []),
  ], data.approvals.length));
}

function renderInbox(data: Inbox): void {
  const nothing = !data.questions.length && !data.proposals.length && !data.blocked.length;
  if (nothing) view.append(el("section", {}, [el("h2", {}, ["Inbox"]), empty("No question, close proposal or blocker is waiting on you.")]));
  if (data.questions.length) {
    view.append(card("Questions for you", [
      el("ul", { class: "plain" }, data.questions.map((q) => questionItem(q, true))),
      ...(canWrite ? [] : [el("p", { class: "muted" }, ["Answering needs operator access. Reply in the ticket's Discord thread."])]),
    ], data.questions.length));
  }
  if (data.proposals.length) {
    view.append(card("Close proposals on your tickets", [el("ul", { class: "plain" }, data.proposals.map((p) => el("li", {}, [
      el("div", {}, [ticketLink(p.id), " ", p.summary]),
      el("div", { class: "muted" }, [`Proposed ${whenLabel(p.close_proposed_at)} by ${p.close_proposed_by}`]),
    ])))], data.proposals.length));
  }
  if (data.blocked.length) {
    view.append(card("Your blocked tickets", [el("ul", { class: "plain" }, data.blocked.map((b) => el("li", {}, [
      el("div", {}, [ticketLink(b.id), " ", b.summary]),
      el("div", { class: "muted" }, [b.blockers.join("; ")]),
    ])))], data.blocked.length));
  }
}

async function showInbox(which: InboxView, mine: number): Promise<void> {
  const data = await tickets.inbox();
  if (mine !== generation) return;
  showCounts(data);
  clear(view);
  if (which === "goals") renderGoals(data);
  else if (which === "approvals") renderApprovals(data);
  else renderInbox(data);
}

// ── list ──────────────────────────────────────────────────────────────────────

function chips(t: TicketRow): HTMLElement {
  const c = t.counts;
  const out: HTMLElement[] = [];
  if (c?.questions) out.push(el("span", { class: "chip hot" }, [`${c.questions} question${c.questions === 1 ? "" : "s"}`]));
  if (c?.feedback) out.push(el("span", { class: "chip hot" }, [`${c.feedback} feedback`]));
  if (c?.comments) out.push(el("span", { class: "chip hot" }, [`${c.comments} unread comment${c.comments === 1 ? "" : "s"}`]));
  if (c?.files) out.push(el("span", { class: "chip" }, [`${c.files} file${c.files === 1 ? "" : "s"}`]));
  const goal = goalChip(t);
  if (goal) out.push(goal);
  if (t.matched) out.push(el("span", { class: "chip" }, [`matched ${kindLabel(t.matched).toLowerCase()}`]));
  return el("div", { class: "chips" }, out);
}

function listRow(t: TicketRow): HTMLElement {
  const row = el("tr", { class: "link" }, [
    el("td", { class: "num" }, [ticketLink(t.id)]),
    el("td", {}, [el("div", {}, [t.summary]), ...(t.snippet ? [el("div", { class: "muted" }, [t.snippet])] : []), chips(t)]),
    el("td", {}, [pill(t)]),
    el("td", { class: "num muted" }, [whenLabel(t.last_turn ?? t.opened)]),
  ]);
  row.addEventListener("click", (ev) => {
    if (!(ev.target instanceof HTMLAnchorElement)) location.hash = `#/t/${encodeURIComponent(t.id)}`;
  });
  return row;
}

async function showList(route: Extract<Route, { view: "list" }>, mine: number): Promise<void> {
  clear(view);
  const search = el("input", { type: "search", name: "q", maxlength: "300", placeholder: "Search summaries, notes, questions, file names", value: route.q, "aria-label": "Search tickets" });
  const status = el("select", { name: "status", "aria-label": "Status" }, [["open", "Open"], ["proposed", "Close proposed"], ["all", "All, including closed"]].map(([v, label]) => el("option", { value: v ?? "" }, [label ?? ""])));
  status.value = route.status;
  const form = el("form", { class: "filters" }, [search, status, el("button", { type: "submit" }, ["Search"])]);
  const go = () => { location.hash = `#/tickets?${new URLSearchParams({ status: status.value, ...(search.value.trim() ? { q: search.value.trim() } : {}) }).toString()}`; };
  form.addEventListener("submit", (ev) => { ev.preventDefault(); go(); });
  status.addEventListener("change", go);
  const body = el("tbody");
  const more = el("button", { class: "quiet", type: "button" }, ["Load more"]);
  const count = el("p", { class: "muted" }, ["Loading…"]);
  view.append(el("section", {}, [
    el("h2", {}, ["Tickets"]), form,
    el("div", { class: "table-wrap" }, [el("table", {}, [el("thead", {}, [el("tr", {}, ["Ticket", "Summary", "Status", "Last activity"].map((h) => el("th", {}, [h])))]), body])]),
    count, more,
  ]));
  let shown = 0;
  const load = async () => {
    more.disabled = true;
    try {
      const page = await tickets.list(route.status, route.q, PAGE, shown);
      if (mine !== generation) return;
      for (const t of page.tickets) body.append(listRow(t));
      shown += page.tickets.length;
      count.textContent = page.total ? `Showing ${shown} of ${page.total}.` : route.q ? "No tickets match that search." : "No tickets.";
      more.hidden = Boolean(route.q) || shown >= page.total || page.tickets.length === 0;
    } catch (e) { fail("Tickets", e); count.textContent = "Could not load tickets."; } finally { more.disabled = false; }
  };
  more.addEventListener("click", () => void load());
  await load();
}

// ── one ticket ────────────────────────────────────────────────────────────────

function milestones(t: Ticket, goal: Goal | null): HTMLElement | null {
  const ticket = t.id;
  const chip = goalChip(t);
  const status = chip ? [el("p", { class: "goal-status" }, [chip, " ", goalBadge(t.goal_status, t.goal_note)?.text ?? ""])] : [];
  if (!goal) return t.goal_state ? card("Milestones", [...status, empty("Milestones are shown to the goal's owner and admins.")]) : null;
  return card("Milestones", [
    ...status,
    el("ol", { class: "plain rail" }, goal.criteria.map((c, i) => el("li", {}, [
      el("span", { class: `step ${c.status}`, title: c.status }, [String(i + 1)]),
      el("div", {}, [el("div", {}, [c.description]), el("div", { class: "muted" }, [[c.status, c.kind === "human" ? "needs a person" : "", c.note].filter(Boolean).join(" · ")]), el("div", { class: "sub" }, [feedbackControl(ticket, { milestone: `m${i + 1}` }, "Give feedback on this milestone"), " · ", commentControl(ticket, { milestone: `m${i + 1}` }, "Comment")])]),
    ]))),
    ...(canWrite && goal.state === "planning" ? [el("p", { class: "actions" }, [approveButton(ticket)]), el("p", { class: "muted" }, ["To change the plan first, post a comment or milestone feedback and ask the agent to revise it."])] : []),
  ]);
}

// ── files: upload and triage ──────────────────────────────────────────────────

/** A button that takes one member out of its container, onto the ticket as its own file. */
function extractButton(ticket: string, parent: string, m: TriageMember): HTMLElement | string {
  if (!canWrite || m.dir || m.size === 0) return "";
  const b = el("button", { class: "link", type: "button" }, ["Extract"]);
  b.addEventListener("click", async () => {
    b.disabled = true;
    b.textContent = "Extracting…";
    try {
      const done = await tickets.extract(ticket, parent, m.path);
      notice(`${m.path} is now a file on this ticket (${done.file.sha256.slice(0, 12)}).`);
      await navigate();
    } catch (e) { fail("Extract", e); b.disabled = false; b.textContent = "Extract"; }
  });
  return b;
}

function members(ticket: string, parent: string, title: string, rows: TriageMember[]): Array<Node | string> {
  if (!rows.length) return [];
  return [...(title ? [el("h3", {}, [title])] : []), el("div", { class: "table-wrap" }, [el("table", {}, [el("tbody", {}, rows.map((m) => el("tr", {}, [
    el("td", { class: "mono" }, [m.path + (m.dir ? "/" : "")]), el("td", { class: "num muted" }, [m.dir ? "" : sizeLabel(m.size)]), el("td", { class: "num" }, [extractButton(ticket, parent, m)]),
  ])))])])];
}

/** Where a file's code analysis stands, with the button that starts it. */
function analysisPart(ticket: string, detail: FileDetail): HTMLElement {
  const size = detail.file.size;
  const state = detail.analysis?.state ?? "absent";
  const out: Array<Node | string> = [el("h3", {}, ["Code analysis"]), el("p", { class: state === "failed" ? "bad" : "muted" }, [analysisLabel(detail.analysis, size)])];
  const startable = canWrite && (size === undefined || size <= ANALYSIS_LIMIT) && ["absent", "failed", "replaced"].includes(state);
  if (startable) {
    const b = el("button", { class: "quiet", type: "button" }, [state === "absent" ? "Analyse its code" : "Analyse it again"]);
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        await tickets.analyze(ticket, detail.file.sha256);
        notice("Code analysis has started. It runs in the background; the file shows as analyzed when it is ready.");
        await navigate();
      } catch (e) { fail("Code analysis", e); b.disabled = false; }
    });
    out.push(b);
  }
  return el("div", {}, out);
}

function triageBody(ticket: string, detail: FileDetail): HTMLElement {
  const state = detail.triage.state;
  const r = detail.triage.result;
  const parent = detail.file.sha256;
  if (state !== "done" || !r) {
    const said: Record<string, string> = {
      queued: "Triage is queued. A large file takes several minutes.", running: "Triage is running. A large file takes several minutes.",
      failed: "Triage failed.", absent: "Triage has not been run on this file.", unavailable: detail.triage.why ?? "Triage is not available for this file.",
    };
    return el("div", { class: "triage" }, [el("p", { class: "muted" }, [said[state] ?? `Triage: ${state}.`]), analysisPart(ticket, detail)]);
  }
  const out: Array<Node | string> = [el("p", { class: "kv" }, [el("b", {}, ["Type: "]), r.type ?? "unknown"]), analysisPart(ticket, detail)];
  if (r.entropy) {
    out.push(
      el("h3", {}, ["Entropy across the file"]),
      el("div", { class: "emap", role: "img", "aria-label": `Entropy map, mean ${r.entropy.mean} of 8, ${Math.round(r.entropy.high_share * 100)}% of samples high` }, r.entropy.windows.map((w) => el("span", { class: `e${entropyStep(w.entropy)}`, title: `offset ${w.offset}: ${w.entropy}` }))),
      el("p", { class: "muted" }, [`Mean ${r.entropy.mean} of 8. ${Math.round(r.entropy.high_share * 100)}% of the samples are high (7.2 or more), which suggests compressed or encrypted data and proves neither.`]),
    );
  }
  if (r.strings) {
    const classes = Object.entries(r.strings.classes);
    out.push(el("h3", {}, ["Notable strings"]));
    out.push(el("p", { class: "muted" }, [r.strings.complete ? "The whole file was scanned." : `Only the first ${sizeLabel(r.strings.scanned_bytes)} was scanned.`]));
    if (!classes.length) out.push(empty("None found."));
    for (const [name, got] of classes) {
      out.push(el("details", {}, [
        el("summary", {}, [`${name.replace(/_/g, " ")} (${got.count})`]),
        el("ul", { class: "plain strings" }, got.shown.map((s) => el("li", {}, [el("span", { class: "mono" }, [s.value]), " ", el("span", { class: "mono muted" }, [s.at])]))),
      ]));
    }
  }
  const c = r.contents;
  if (c?.readable) {
    out.push(el("h3", {}, ["Contents"]), el("p", { class: "muted" }, [`${c.files ?? 0} files in ${c.members ?? 0} entries, ${sizeLabel(c.bytes_inside)} inside. A listing only: nothing was extracted.`]));
    out.push(...members(ticket, parent, "Largest", (c.largest ?? []).slice(0, 10)));
    out.push(el("details", {}, [el("summary", {}, [`First ${(c.shown ?? []).length} entries${c.not_shown ? `, ${c.not_shown} more not shown` : ""}`]), ...members(ticket, parent, "", (c.shown ?? []).slice(0, 200))]));
  } else if (c) {
    out.push(el("h3", {}, ["Contents"]), el("p", { class: "muted" }, [`Not a container 7-Zip can list (${c.why ?? "no reason given"}).`]));
  }
  for (const [part, why] of Object.entries(r.errors ?? {})) out.push(el("p", { class: "bad" }, [`The ${part} part failed: ${why}`]));
  return el("div", { class: "triage" }, out);
}

function fileItem(ticket: string, f: FileEntry): HTMLElement {
  const expired = Boolean(f.expires) && new Date(f.expires ?? "") < new Date();
  const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, ["Show triage and analysis"]);
  const item = el("li", {}, [
    el("div", {}, [f.name ?? "(unnamed)", " ", el("span", { class: "pill" }, [expired ? "expired" : (f.state ?? "")]),
      ...(f.analysis && !expired ? [" ", el("span", { class: "pill" }, [`code ${f.analysis}`])] : [])]),
    el("div", { class: "muted" }, [[sizeLabel(f.size), (f.declared ?? "").replace("_", " "), f.parent ? `extracted from ${f.parent.slice(0, 12)}` : "", f.expires ? `${expired ? "deleted after" : "kept until"} ${f.expires.slice(0, 10)}` : ""].filter(Boolean).join(" · ")]),
    el("div", { class: "mono muted" }, [f.sha256]),
    el("div", {}, [open]),
  ]);
  let shown: HTMLElement | null = null;
  open.addEventListener("click", async () => {
    if (shown) { shown.remove(); shown = null; open.textContent = "Show triage and analysis"; open.setAttribute("aria-expanded", "false"); return; }
    open.disabled = true;
    try {
      shown = triageBody(ticket, await (canWrite ? tickets.triage : tickets.file)(ticket, f.sha256));
      item.append(shown);
      open.textContent = "Hide triage and analysis";
      open.setAttribute("aria-expanded", "true");
    } catch (e) { fail("Triage", e); } finally { open.disabled = false; }
  });
  return item;
}

function remembered(key: string): string | null {
  try { return window.localStorage.getItem(key); } catch { return null; }
}
function remember(key: string, upload: string | null): void {
  try { if (upload) window.localStorage.setItem(key, upload); else window.localStorage.removeItem(key); } catch { /* storage is off: an upload simply cannot resume after a reload */ }
}

/** Choose a file, say what it is, send it. A half-sent file resumes when chosen again. */
function uploadForm(ticket: string): HTMLElement {
  const picker = el("input", { type: "file", "aria-label": "File to upload" });
  const declared = el("select", { "aria-label": "What kind of file" }, DECLARED_KINDS.map(([v, text]) => el("option", { value: v }, [text])));
  const start = el("button", { type: "submit" }, ["Upload"]);
  const pause = el("button", { class: "quiet", type: "button" }, ["Pause"]);
  const bar = el("progress", { max: "1", value: "0" });
  const status = el("p", { class: "muted", role: "status" }, ["Up to 15 GB. The file is stored for one year, read by the analysis sandbox and never run."]);
  pause.hidden = true;
  bar.hidden = true;
  let stop = false;
  const form = el("form", { class: "upload" }, [picker, declared, start, pause, bar, status]);
  pause.addEventListener("click", () => { stop = true; pause.disabled = true; });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const file = picker.files?.[0];
    if (!file) { notice("Choose a file first.", true); return; }
    if (file.size === 0) { notice("That file is empty.", true); return; }
    const key = resumeKey(ticket, file);
    stop = false;
    uploading = true;
    start.disabled = picker.disabled = declared.disabled = true;
    pause.hidden = bar.hidden = false;
    pause.disabled = false;
    try {
      // Resume the upload this browser began for the same file, if the vault still has it.
      let target = { url: "", chunk: 0, size: file.size };
      const earlier = remembered(key);
      const saved = earlier ? (JSON.parse(earlier) as { upload: string; chunk: number }) : null;
      let upload = saved?.upload ?? "";
      if (saved) target = { url: `/uploads/${saved.upload}`, chunk: saved.chunk, size: file.size };
      const begin = async () => {
        const opened = await tickets.openUpload(ticket, file.name, file.size, declared.value);
        upload = opened.upload;
        target = { url: opened.url, chunk: opened.chunk, size: opened.size };
        remember(key, JSON.stringify({ upload, chunk: opened.chunk }));
      };
      if (!saved) await begin();
      const run = () => send(file, target, (p) => { bar.value = p.size ? p.sent / p.size : 0; status.textContent = `Sending ${progressLabel(p.sent, p.size)}`; }, { stop: () => stop });
      try { await run(); } catch (e) {
        if (!(saved && e instanceof UploadError && e.status === 404)) throw e;
        await begin(); // the remembered upload was swept: start over
        await run();
      }
      status.textContent = "Checking the file and adding it to the ticket…";
      const done = await tickets.registerFile(ticket, upload);
      remember(key, null);
      uploading = false;
      notice(done.triage === "unavailable" ? `${file.name} is on the ticket.` : `${file.name} is on the ticket. Triage has started.`);
      await navigate();
    } catch (e) {
      if (e instanceof UploadError && e.message === "paused") status.textContent = "Paused. Choose the same file and press Upload to continue where it stopped.";
      else { status.textContent = "The upload stopped. Choose the same file and press Upload to continue."; fail("Upload", e); }
    } finally {
      uploading = false;
      start.disabled = picker.disabled = declared.disabled = false;
      pause.hidden = true;
    }
  });
  return form;
}

function turnBody(turn: StoredTurn): HTMLElement {
  const flag = (id: string): Array<Node | string> => {
    const claim = claimIndex(id);
    return claim === undefined ? [] : [el("div", {}, [feedbackControl(turn.ticket, { rid: turn.rid, claim }, "Flag this claim")])];
  };
  const b = turn.body;
  const out: Array<Node | string> = [
    el("div", { class: "muted" }, [[`asked by ${b.asked_by ?? "unknown"}`, `${b.tokens_in ?? 0} tokens in`, `${b.tokens_out ?? 0} out`].join(" · ")]),
    el("h3", {}, ["Question"]), el("pre", {}, [b.question ?? ""]),
  ];
  const tools = b.trace?.tools ?? [];
  if (tools.length) {
    out.push(el("h3", {}, [`Tool calls (${tools.length})`]), el("div", { class: "table-wrap" }, [el("table", {}, [el("tbody", {}, tools.map((t) => el("tr", {}, [
      el("td", { class: "num" }, [String(t.seq)]), el("td", { class: "mono" }, [t.name]), el("td", { class: "mono muted" }, [t.args]),
      el("td", { class: t.outcome === "ok" ? "ok" : "bad" }, [t.outcome]), el("td", { class: "num muted" }, [`${t.ms} ms`]),
    ])))])]));
  }
  const verdicts = b.trace?.verdicts ?? [];
  if (verdicts.length) {
    out.push(el("h3", {}, [`Claims checked (${verdicts.length})`]), el("ul", { class: "plain" }, verdicts.map((v) => el("li", {}, [
      el("span", { class: "pill" }, [v.verdict]), " ", v.sentence, ...(v.because ? [el("div", { class: "muted" }, [v.because])] : []), ...flag(v.claim),
    ]))));
  }
  out.push(el("h3", {}, ["Answer"]), el("pre", {}, [b.answer ?? ""]));
  return el("div", { class: "turn" }, out);
}

/** What the timeline needs to say whether the agent has seen an event. */
interface Seen { unread: Set<string>; read: Map<string, { rid: string; at: string }>; reading: string[] }

/** The "Now" lines of a ticket: whether the agent is running, and what waits on a person. */
function nowCard(detail: TicketDetail): HTMLElement {
  const t = detail.ticket;
  const lines = nowLines({
    activity: detail.activity ?? null, goal_state: t.goal_state, questions: t.record.questions.length, unread: t.record.feedback.length + (t.record.unread_comments?.length ?? 0),
    last_turn: t.record.last_turn?.at ?? null, status: t.status, close_proposed_at: t.close_proposed_at,
  });
  return el("ul", { class: "plain now", "aria-live": "polite" }, lines.map((l) => el("li", { class: l.tone }, [l.text])));
}

function eventItem(ref: string, e: TicketEvent, seen: Seen): HTMLElement {
  const item = el("li", { class: "event" }, [
    el("div", {}, [el("span", { class: "pill" }, [kindLabel(e.kind)])]),
    el("div", { class: "said" }, [eventSummary(e) || " "]),
    el("div", { class: "sub muted" }, [`#${e.seq} · ${whenLabel(e.at)} UTC · ${e.actor}`]),
  ]);
  const state = readState(e, seen.unread, seen.read, seen.reading);
  if (state) item.append(el("div", { class: `sub seen ${state.seen}` }, [state.text]));
  const rid = typeof e.payload["rid"] === "string" ? (e.payload["rid"] as string) : "";
  if (e.kind === "turn" && rid) {
    const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, ["Show what the agent was asked and answered"]);
    let shown: HTMLElement | null = null;
    open.addEventListener("click", async () => {
      if (shown) { shown.remove(); shown = null; open.textContent = "Show what the agent was asked and answered"; open.setAttribute("aria-expanded", "false"); return; }
      open.disabled = true;
      try {
        shown = turnBody(await tickets.turn(ref, rid));
        item.append(shown);
        open.textContent = "Hide the turn";
        open.setAttribute("aria-expanded", "true");
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) notice("Only the person who asked, the ticket's owner or an admin can open this turn.", true);
        else if (err instanceof ApiError && err.status === 404) notice("This turn's stored copy is gone; the event is all that remains.", true);
        else fail("Turn", err);
      } finally { open.disabled = false; }
    });
    item.append(el("div", { class: "sub" }, [open, " · ", feedbackControl(ref, { rid }, "Give feedback on this turn"), " · ", commentControl(ref, { rid }, "Comment")]));
  } else if (!["comment", "feedback", "feedback_consumed"].includes(e.kind)) {
    // Every other step of the timeline (a checkpoint, a note, a status change) by its seq.
    item.append(el("div", { class: "sub" }, [feedbackControl(ref, { seq: e.seq }, "Give feedback on this step"), " · ", commentControl(ref, { seq: e.seq }, "Comment")]));
  }
  return item;
}

async function showTicket(ref: string, mine: number): Promise<void> {
  const [detail, page] = await Promise.all([tickets.get(ref), tickets.older(ref, Number.MAX_SAFE_INTEGER)]);
  if (mine !== generation) return;
  clear(view);
  const t = detail.ticket;
  let now = nowCard(detail);
  const seen: Seen = { unread: new Set([...t.record.feedback, ...(t.record.unread_comments ?? [])].map((f) => f.id)), read: new Map(), reading: detail.activity?.reading ?? [] };
  const head = el("section", {}, [
    el("h2", {}, [`${t.id}: ${t.summary}`]),
    el("p", { class: "meta" }, [pill(t), " ", el("span", { class: "muted" }, [`${t.category} · opened ${whenLabel(t.opened)} UTC by ${t.requester}`])]),
    now,
    el("p", { class: "kv" }, [el("b", {}, ["Done when: "]), t.exit_criteria]),
    ...(t.success_definition ? [el("p", { class: "kv" }, [el("b", {}, ["Success: "]), t.success_definition])] : []),
    ...t.constraints.map((c) => el("p", { class: "kv" }, [el("b", {}, ["Constraint: "]), c])),
    ...t.blockers.map((b) => el("p", { class: "kv bad" }, [el("b", {}, ["Blocked: "]), b])),
    ...(t.close_proposed_at && t.status !== "done" ? [el("p", { class: "kv" }, [el("b", {}, ["Close proposed: "]), `${whenLabel(t.close_proposed_at)} UTC by ${t.close_proposed_by}`])] : []),
    ...(t.context ? [el("details", {}, [el("summary", {}, ["Current context, as the agent reads it"]), el("pre", { class: "context" }, [t.context])])] : []),
    ...(canWrite ? [statusControl(t)] : []),
  ]);

  const list = el("ul", { class: "plain" });
  let newest = 0;
  let oldest = Number.MAX_SAFE_INTEGER;
  const add = (events: TicketEvent[], atTop: boolean) => {
    const ordered = atTop ? [...events].sort((a, b) => a.seq - b.seq) : events;
    // A page comes newest first, so the event that read a piece of feedback is in the same
    // page as that feedback or in one already loaded.
    readIndex(events, seen.read);
    for (const e of ordered) {
      newest = Math.max(newest, e.seq);
      oldest = Math.min(oldest, e.seq);
      const node = eventItem(t.id, e, seen);
      if (atTop) list.prepend(node); else list.append(node);
    }
  };
  add(page.events, false);
  const older = el("button", { class: "quiet", type: "button" }, ["Load older events"]);
  older.hidden = page.next === null;
  older.addEventListener("click", async () => {
    older.disabled = true;
    try {
      const next = await tickets.older(t.id, oldest);
      if (mine !== generation) return;
      add(next.events, false);
      older.hidden = next.next === null;
    } catch (e) { fail("Events", e); } finally { older.disabled = false; }
  });
  const timeline = card("Timeline", [page.events.length ? list : empty("No events."), older]);

  const record = t.record;
  const side: HTMLElement[] = [];
  const rail = milestones(t, detail.goal);
  if (rail) side.push(rail);
  side.push(card("Open questions", [record.questions.length ? el("ul", { class: "plain" }, record.questions.map((q) => questionItem(q, false, t.id))) : empty("None.")], record.questions.length));
  side.push(card("Files", [
    record.files.length ? el("ul", { class: "plain" }, record.files.map((f) => fileItem(t.id, f))) : empty("None."),
    ...(canWrite && t.status !== "done" ? [uploadForm(t.id)] : []),
  ], record.files.length));
  if (record.feedback.length) {
    side.push(card("Feedback the agent has not read", [el("ul", { class: "plain" }, record.feedback.map((f) => el("li", {}, [
      el("div", {}, [el("b", {}, [f.id]), " ", el("span", { class: "pill" }, [f.category.replace("_", " ")]), " ", f.text ?? ""]),
      el("div", { class: "muted" }, [[feedbackTarget(f), f.by ?? ""].filter(Boolean).join(" · ")]),
    ])))], record.feedback.length));
  }
  const waiting = record.unread_comments ?? [];
  if (waiting.length) {
    side.push(card("Comments the agent has not read", [el("ul", { class: "plain" }, waiting.map((c) => el("li", {}, [
      el("div", {}, [el("b", {}, [c.id]), " ", c.text ?? ""]),
      el("div", { class: "muted" }, [[feedbackTarget(c) || "the whole ticket", c.by ?? ""].filter(Boolean).join(" · ")]),
    ])))], waiting.length));
  }
  view.append(head, el("div", { class: "columns" }, [el("div", {}, [timeline]), el("div", {}, side)]));

  // New events arrive on a timer while the tab is visible; a change reloads the side panels.
  // The "Now" lines are refreshed on their own, form in progress or not: a turn records
  // nothing in the timeline until it finishes, so they are the only sign of one running.
  refresher = window.setInterval(async () => {
    if (document.hidden || mine !== generation) return;
    try {
      const fresh = nowCard(await tickets.get(t.id));
      if (mine !== generation) return;
      now.replaceWith(fresh);
      now = fresh;
    } catch { /* the next tick tries again */ }
    if (editing()) return;
    try {
      const fresh = await tickets.newer(t.id, newest);
      if (mine !== generation || !fresh.events.length) return;
      if (!page.events.length || fresh.events.some((e) => e.kind !== "turn")) { void navigate(); return; }
      add(fresh.events, true);
    } catch { /* the next tick tries again; a persistent failure shows on navigation */ }
  }, REFRESH_MS);
}

/** True while a person is part-way through a form: a refresh then would discard their words. */
function editing(): boolean {
  if (uploading || view.querySelector("form.feedback, .triage")) return true;
  if (document.activeElement instanceof HTMLElement && document.activeElement.closest("form.answer")) return true;
  return Array.from(view.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("form.answer input, form.answer textarea")).some((f) => (f instanceof HTMLInputElement && f.type === "radio" ? f.checked : f.value.trim() !== ""));
}

// ── routing ───────────────────────────────────────────────────────────────────

async function navigate(): Promise<void> {
  const mine = ++generation;
  if (refresher !== undefined) { window.clearInterval(refresher); refresher = undefined; }
  const route = parseRoute(location.hash);
  drawNav("tickets", sectionOf(route.view));
  try {
    if (route.view === "inbox" || route.view === "goals" || route.view === "approvals") { clear(view); view.append(empty("Loading…")); await showInbox(route.view, mine); }
    else {
      // The tabs' counts on pages that do not load the inbox themselves; a failure leaves them bare.
      void tickets.inbox().then(showCounts, () => undefined);
      if (route.view === "list") await showList(route, mine);
      else { clear(view); view.append(empty("Loading…")); await showTicket(route.ref, mine); }
    }
  } catch (e) {
    if (mine !== generation) return;
    clear(view);
    const gone = e instanceof ApiError && e.status === 404;
    view.append(el("section", {}, [el("h2", {}, [gone ? "No such ticket" : "Could not load this page"]), empty(gone ? "Check the ticket number." : "Try again in a moment."), el("p", {}, [el("a", { href: "#/tickets" }, ["All tickets"])])]));
    if (!gone) fail("Load", e);
  }
}

async function main(): Promise<void> {
  window.addEventListener("hashchange", () => void navigate());
  // The tier decides whether forms are drawn, so it is known before the first view.
  try {
    const a = await api.account();
    canWrite = a.tier === "operator" || a.tier === "admin";
    document.getElementById("who")!.textContent = `${a.email} · ${a.tier ?? "no tier"}`;
  } catch (e) { fail("Account", e); }
  void navigate();
}
void main();
