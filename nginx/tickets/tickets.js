"use strict";
(() => {
  // src/api.ts
  var ApiError = class extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  };
  var WRITE_HEADERS = { "content-type": "application/json", "x-requested-with": "titus-settings" };
  async function call(method, path, body) {
    const r = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body === void 0 ? { accept: "application/json", "x-requested-with": "titus-settings" } : { accept: "application/json", ...WRITE_HEADERS },
      body: body === void 0 ? void 0 : JSON.stringify(body)
    });
    const text = await r.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
    }
    if (!r.ok) throw new ApiError(r.status, String(data["error"] ?? text.slice(0, 120) ?? `HTTP ${r.status}`));
    return data;
  }
  var api = {
    account: () => call("GET", "/api/account"),
    keys: () => call("GET", "/api/keys"),
    setKey: (name, value) => call("POST", "/api/keys", { name, value }),
    clearKey: (name) => call("DELETE", `/api/keys/${encodeURIComponent(name)}`),
    prefs: () => call("GET", "/api/prefs"),
    setPref: (key, value) => call("POST", "/api/prefs", { key, value }),
    clearPref: (key) => call("DELETE", `/api/prefs/${encodeURIComponent(key)}`),
    approvals: () => call("GET", "/api/approvals"),
    decide: (session, id, approve) => call("POST", `/api/sessions/${encodeURIComponent(session)}/approvals/${encodeURIComponent(id)}`, { approve })
  };

  // src/dom.ts
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const c of children) node.append(typeof c === "string" ? document.createTextNode(c) : c);
    return node;
  }
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }
  var timer;
  function notice(text, bad = false) {
    const n = document.getElementById("notice");
    if (!n) return;
    n.textContent = text;
    n.className = "show" + (bad ? " bad" : "");
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      n.className = "";
    }, 6e3);
  }

  // src/ticket-format.ts
  function statusLabel(t) {
    const status = t.status ?? "";
    if (t.close_proposed_at && status !== "done") return "close proposed";
    return status === "done" ? "closed" : status;
  }
  function sizeLabel(bytes) {
    if (bytes === void 0 || !Number.isFinite(bytes)) return "";
    if (bytes < 1e3) return `${bytes} B`;
    const units = ["KB", "MB", "GB"];
    let n = bytes / 1e3;
    let i = 0;
    while (n >= 1e3 && i < units.length - 1) {
      n /= 1e3;
      i += 1;
    }
    return `${n.toFixed(1)} ${units[i]}`;
  }
  function whenLabel(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toISOString().slice(0, 16).replace("T", " ");
  }
  function howToAnswer(q) {
    switch (q.answer_type) {
      case "choice":
        return `Choose one: ${(q.options ?? []).join(" | ")}`;
      case "yes_no":
        return "Answer yes or no";
      case "number":
        return "Answer with a number";
      case "file":
        return "Answer with a file";
      default:
        return "Answer in your own words";
    }
  }
  var FEEDBACK_CATEGORIES = [
    ["wrong_fact", "A fact is wrong"],
    ["missing", "Something is missing"],
    ["wrong_approach", "Wrong approach"],
    ["unclear", "Unclear"],
    ["good", "This was good"]
  ];
  function answerBody(q, input, note) {
    const raw = input.raw.trim();
    const extra = note.trim() ? { note: note.trim() } : {};
    if (input.kind === "other") return raw ? { question: q.id, other: raw, ...extra } : "Write your answer first.";
    switch (q.answer_type) {
      case "choice":
        return (q.options ?? []).includes(raw) ? { question: q.id, value: raw, ...extra } : "Choose one of the options.";
      case "yes_no":
        return raw === "yes" || raw === "no" ? { question: q.id, value: raw === "yes", ...extra } : "Choose yes or no.";
      case "number":
        return raw !== "" && Number.isFinite(Number(raw)) ? { question: q.id, value: Number(raw), ...extra } : "Enter a number.";
      default:
        return raw ? { question: q.id, value: raw, ...extra } : "Write your answer first.";
    }
  }
  var DECLARED_KINDS = [
    ["", "Not sure"],
    ["executable", "Executable or library"],
    ["firmware", "Firmware image"],
    ["disk_image", "Disk image"],
    ["memory_dump", "Memory dump"],
    ["archive", "Archive"],
    ["capture", "Network capture"],
    ["other", "Something else"]
  ];
  var ANALYSIS_LIMIT = 1024 ** 3;
  function analysisLabel(a, size) {
    if (size !== void 0 && size > ANALYSIS_LIMIT) return "Too large for code analysis (1 GiB at most). Extract the program you need from it and analyse that.";
    switch (a?.state) {
      case "running":
        return "Code analysis is running. A small program takes minutes, a large one up to an hour.";
      case "ready":
        return "Code analysis is ready. Ask the agent about this file in the ticket's thread.";
      case "failed":
        return `Code analysis failed${a.error ? `: ${a.error}` : "."}`;
      case "replaced":
        return "Another file was analysed since, so this one's analysis was dropped. Start it again to read its code.";
      case "unavailable":
        return a.why ?? "Code analysis is not available for this file.";
      default:
        return "Its code has not been analysed.";
    }
  }
  function entropyStep(value) {
    return Math.max(0, Math.min(8, Math.round(value)));
  }
  function progressLabel(sent, size) {
    const share = size > 0 ? Math.floor(sent / size * 100) : 0;
    return `${share}% \xB7 ${sizeLabel(sent)} of ${sizeLabel(size)}`;
  }
  function resumeKey(ticket, file) {
    return `vulkan-upload:${ticket}:${file.size}:${file.lastModified}:${file.name}`;
  }
  function claimIndex(id) {
    const found = /^c(\d{1,3})$/.exec(id);
    return found ? Number(found[1]) : void 0;
  }
  var plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  function nowLines(t) {
    const out = [];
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
  function approvedNote(unattended) {
    return unattended ? "Approved the plan. The bot starts on milestone 1 shortly and reports in your Discord DMs." : "Approved the plan. This ticket was not opened in a Discord thread, so the bot does not run it unattended: a milestone is worked when a turn is asked on the ticket.";
  }
  var GOAL_BADGES = {
    draft: { label: "Draft", tone: "wait", text: "The plan waits for the owner's approval. No milestone runs before that." },
    working: { label: "Working", tone: "live", text: "A run is in progress, or the bot starts the next one on its own." },
    stuck: { label: "Stuck", tone: "stuck", text: "A milestone or the ticket is blocked. It needs an answer, or the blocker cleared, before a run can start." },
    stopped: { label: "Stopped", tone: "idle", text: "No unattended runs. A milestone is worked only when a turn is asked on the ticket." },
    review: { label: "Review", tone: "wait", text: "The agent proposed the goal as complete. It waits on the owner to close the ticket or say what is missing." },
    done: { label: "Done", tone: "done", text: "The ticket is closed." },
    cancelled: { label: "Cancelled", tone: "idle", text: "The goal was cancelled." }
  };
  function goalBadge(status, note) {
    const badge = status && Object.hasOwn(GOAL_BADGES, status) ? GOAL_BADGES[status] : void 0;
    if (!badge) return null;
    return note && status === "stopped" ? { ...badge, text: `${note} A milestone is worked only when a turn is asked on the ticket, or after \`/goal start\` in Discord.` } : badge;
  }
  function goalWait(state) {
    return state === "planning" ? "The plan is a draft; no milestone runs until you approve it. Open the ticket to read the milestones first." : "The agent proposed the goal as complete. Review the work, then close the ticket or say what is missing.";
  }
  function readIndex(events, into = /* @__PURE__ */ new Map()) {
    for (const e of events) {
      if (e.kind !== "feedback_consumed" || !Array.isArray(e.payload["ids"])) continue;
      for (const id of e.payload["ids"]) {
        if (typeof id === "string" && !into.has(id)) into.set(id, { rid: typeof e.payload["rid"] === "string" ? e.payload["rid"] : "", at: e.at });
      }
    }
    return into;
  }
  function readState(e, unread, read, reading) {
    if (e.kind !== "feedback" && e.kind !== "comment") return null;
    const id = typeof e.payload["id"] === "string" ? e.payload["id"] : "";
    if (reading.includes(id)) return { seen: "now", text: "The agent is reading this now." };
    if (unread.has(id)) return { seen: "no", text: "Not read by the agent yet." };
    const by = read.get(id);
    if (!by) return { seen: "yes", text: "Read by the agent." };
    return { seen: "yes", text: `Read by the agent ${whenLabel(by.at)} UTC${by.rid ? `, in turn ${by.rid.slice(0, 8)}` : ""}.` };
  }
  function feedbackTarget(f) {
    const t = f.target ?? {};
    const parts = [];
    if (t.milestone) parts.push(`milestone ${t.milestone}`);
    if (t.rid) parts.push(`turn ${t.rid}${t.claim !== void 0 ? `, claim ${t.claim}` : ""}`);
    if (t.seq !== void 0) parts.push(`event #${t.seq}`);
    return parts.join("; ");
  }
  var str = (v) => typeof v === "string" ? v : v === void 0 || v === null ? "" : String(v);
  function eventSummary(e) {
    const p = e.payload ?? {};
    switch (e.kind) {
      case "opened":
        return str(p["summary"]);
      case "turn": {
        const tools = Array.isArray(p["tools"]) ? p["tools"] : [];
        const failed = tools.filter((t) => str(t["outcome"]) !== "ok").length;
        const ran = tools.length ? `${tools.length} tool call${tools.length === 1 ? "" : "s"}${failed ? `, ${failed} not ok` : ""}` : "no tool calls";
        return `Agent turn on ${str(p["surface"])}: ${ran}, stop ${str(p["stop"]) || "unknown"}`;
      }
      case "question":
        return `${str(p["id"])}: ${str(p["text"])}`;
      case "answer":
        return `${str(p["question"])} answered: ${str(p["value"])}${p["note"] ? ` (${str(p["note"])})` : ""}`;
      case "file":
        return [
          str(p["name"]) || str(p["sha256"]).slice(0, 12),
          str(p["state"]),
          p["analysis"] ? `code ${str(p["analysis"])}` : ""
        ].filter(Boolean).join(" ") + (typeof p["size"] === "number" ? `, ${sizeLabel(p["size"])}` : "");
      case "approval":
        return `${str(p["tool"])} ${str(p["decision"])}${p["reason"] ? `: ${str(p["reason"])}` : ""}`;
      case "feedback":
        return `${str(p["id"])} ${str(p["category"]).replace("_", " ")}: ${str(p["text"]) || "(no text)"}`;
      case "comment": {
        const on = feedbackTarget({ target: p["target"] });
        return `${on ? `on ${on}: ` : ""}${str(p["text"])}`;
      }
      case "feedback_consumed":
        return `${(Array.isArray(p["ids"]) ? p["ids"].map(str) : []).join(", ")} read by turn ${str(p["rid"])}`;
      case "checkpoint":
        return str(p["completed"]) || str(p["current_state"]) || "handoff";
      case "auto_trace":
        return str(p["completed"]) || "automatic trace";
      case "goal_state":
        return `Goal ${str(p["state"])}`;
      case "close_proposed":
        return str(p["outcome"]);
      case "closed":
        return str(p["reason"]) || "closed";
      case "attached":
        return `thread ${str(p["thread"])} attached`;
      default:
        return str(p["text"]) || str(p["reason"]);
    }
  }
  var KIND_LABELS = {
    opened: "Opened",
    note: "Note",
    decision: "Decision",
    finding: "Finding",
    blocker: "Blocker",
    unblocked: "Unblocked",
    amended: "Amended",
    attached: "Thread",
    checkpoint: "Handoff",
    auto_trace: "Trace",
    close_proposed: "Close proposed",
    closed: "Closed",
    reopened: "Reopened",
    goal_state: "Goal",
    turn: "Turn",
    question: "Question",
    answer: "Answer",
    file: "File",
    approval: "Approval",
    feedback: "Feedback",
    feedback_consumed: "Feedback read",
    comment: "Comment",
    imported_legacy: "Imported"
  };
  function kindLabel(kind) {
    return KIND_LABELS[kind] ?? kind;
  }
  function parseRoute(hash) {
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
  function tabLabel(name, waiting) {
    return waiting > 0 ? `${name} (${waiting})` : name;
  }

  // src/nav.ts
  var TABS = [
    { section: "inbox", label: "Inbox", route: "#/" },
    { section: "goals", label: "Goals", route: "#/goals" },
    { section: "approvals", label: "Approvals", route: "#/approvals" },
    { section: "tickets", label: "Tickets", route: "#/tickets" },
    { section: "settings", label: "Settings", route: null }
  ];
  function sectionOf(view2) {
    return view2 === "inbox" || view2 === "goals" || view2 === "approvals" ? view2 : "tickets";
  }
  function inboxCounts(data) {
    return {
      inbox: data.questions.length + data.proposals.length + data.blocked.length,
      goals: (data.goals ?? []).filter((g) => g.waiting ?? true).length,
      approvals: data.approvals.length
    };
  }
  function tabs(page, current, counts = {}) {
    return TABS.map((t) => ({
      section: t.section,
      label: tabLabel(t.label, counts[t.section] ?? 0),
      href: t.route === null ? "/settings/" : page === "tickets" ? t.route : `/tickets/${t.route}`,
      current: t.section === current
    }));
  }
  var drawn = null;
  function drawNav(page, current, counts) {
    const nav = document.getElementById("sections");
    if (!nav) return;
    drawn = { page, current, counts: counts ?? drawn?.counts ?? {} };
    nav.setAttribute("aria-label", "Sections");
    for (const t of tabs(page, current, drawn.counts)) {
      let a = nav.querySelector(`a[data-section="${t.section}"]`);
      if (!a) nav.append(a = el("a", { href: t.href, "data-section": t.section }));
      if (a.textContent !== t.label) a.textContent = t.label;
      if (t.current) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
  }
  function showCounts(data) {
    if (drawn) drawNav(drawn.page, drawn.current, inboxCounts(data));
  }

  // src/tickets-api.ts
  var ref = (r) => encodeURIComponent(r);
  var tickets = {
    list: (status, q, limit, offset) => {
      const params = new URLSearchParams({ status, limit: String(limit), offset: String(offset) });
      if (q) params.set("q", q);
      return call("GET", `/api/tickets?${params.toString()}`);
    },
    get: (r) => call("GET", `/api/tickets/${ref(r)}`),
    newer: (r, after) => call("GET", `/api/tickets/${ref(r)}/events?after=${after}&limit=200`),
    older: (r, before) => call("GET", `/api/tickets/${ref(r)}/events?before=${before}&limit=40`),
    turn: (r, rid) => call("GET", `/api/tickets/${ref(r)}/turns/${encodeURIComponent(rid)}`),
    inbox: () => call("GET", "/api/inbox"),
    answer: (r, body) => call("POST", `/api/tickets/${ref(r)}/answers`, body),
    openUpload: (r, name, size, declared) => call("POST", `/api/tickets/${ref(r)}/uploads`, { name, size, ...declared ? { declared } : {} }),
    registerFile: (r, upload) => call("POST", `/api/tickets/${ref(r)}/files`, { upload }),
    file: (r, sha) => call("GET", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}`),
    // The POST starts triage and records finished work; the GET only reads (no cross-site effect).
    triage: (r, sha) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/triage`, {}),
    usage: () => call("GET", "/api/uploads/usage"),
    extract: (r, sha, member) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/members`, { member }),
    analyze: (r, sha) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/analysis`, {}),
    feedback: (r, body) => call("POST", `/api/tickets/${ref(r)}/feedback`, body),
    comment: (r, body) => call("POST", `/api/tickets/${ref(r)}/comments`, body),
    approvePlan: (r) => call("POST", `/api/tickets/${ref(r)}/goal/approve`, {}),
    close: (r, reason2) => call("POST", `/api/tickets/${ref(r)}/close`, reason2 ? { reason: reason2 } : {}),
    reopen: (r, reason2) => call("POST", `/api/tickets/${ref(r)}/reopen`, { reason: reason2 })
  };

  // src/upload.ts
  var UploadError = class extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  };
  var HEADERS = { "x-requested-with": "titus-settings" };
  var RETRIES = 5;
  async function reason(r) {
    try {
      return String((await r.json()).error ?? `HTTP ${r.status}`);
    } catch {
      return `HTTP ${r.status}`;
    }
  }
  async function offsetOf(target, fetcher) {
    const r = await fetcher(target.url, { method: "HEAD", credentials: "same-origin", headers: HEADERS });
    if (!r.ok) throw new UploadError(r.status, r.status === 404 ? "the upload is gone; start it again" : `HTTP ${r.status}`);
    const offset = Number(r.headers.get("upload-offset"));
    if (!Number.isInteger(offset) || offset < 0) throw new UploadError(502, "the vault did not report an offset");
    return offset;
  }
  async function send(file, target, onProgress, opts = {}) {
    const fetcher = opts.fetcher ?? ((url, init) => fetch(url, init));
    const wait = opts.wait ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    let offset = await offsetOf(target, fetcher);
    let failures = 0;
    onProgress({ sent: offset, size: target.size });
    for (; ; ) {
      if (opts.stop?.()) throw new UploadError(0, "paused");
      const end = Math.min(offset + target.chunk, target.size);
      let r = null;
      try {
        r = await fetcher(target.url, {
          method: "PATCH",
          credentials: "same-origin",
          headers: { ...HEADERS, "content-type": "application/offset+octet-stream", "upload-offset": String(offset) },
          body: file.slice(offset, end)
        });
      } catch {
        r = null;
      }
      if (r && r.status === 204) {
        failures = 0;
        offset = Number(r.headers.get("upload-offset"));
        onProgress({ sent: offset, size: target.size });
        const sha = r.headers.get("upload-sha256");
        if (sha) return sha;
        if (offset >= target.size) throw new UploadError(502, "the vault did not confirm the file");
        continue;
      }
      if (r && [400, 401, 403, 404, 413, 415].includes(r.status)) throw new UploadError(r.status, await reason(r));
      failures += 1;
      if (failures > RETRIES) throw new UploadError(r?.status ?? 0, r ? await reason(r) : "the connection kept failing");
      await wait(Math.min(3e4, 1e3 * 2 ** (failures - 1)));
      offset = await offsetOf(target, fetcher);
      onProgress({ sent: offset, size: target.size });
    }
  }

  // src/tickets.ts
  var view = document.getElementById("view");
  var PAGE = 50;
  var REFRESH_MS = 2e4;
  var generation = 0;
  var refresher;
  var canWrite = false;
  var uploading = false;
  function fail(what, err) {
    const msg = err instanceof ApiError ? err.status === 401 ? "sign in again" : err.message : err instanceof Error ? err.message : String(err);
    notice(`${what}: ${msg}`, true);
  }
  function pill(t) {
    const label = statusLabel(t);
    return el("span", { class: `pill ${label === "close proposed" ? "proposed" : label}` }, [label || "unknown"]);
  }
  function card(title, children, count) {
    return el("section", {}, [el("h2", {}, [count === void 0 ? title : `${title} (${count})`]), ...children]);
  }
  function empty(text) {
    return el("p", { class: "empty" }, [text]);
  }
  function ticketLink(id, text) {
    return el("a", { href: `#/t/${encodeURIComponent(id)}` }, [text ?? id]);
  }
  function questionItem(q, withTicket, ticket = q.ticket) {
    const lines = [el("div", {}, [el("b", {}, [q.id]), " ", q.text])];
    const facts = [howToAnswer(q)];
    if (q.milestone) facts.push(`milestone ${q.milestone}`);
    if (q.to?.length) facts.push(`asked of ${q.to.join(", ")}`);
    lines.push(el("div", { class: "muted" }, [facts.join(" \xB7 ")]));
    if (q.blocks) lines.push(el("div", { class: "muted" }, [`Blocks: ${q.blocks}`]));
    if (q.default) lines.push(el("div", { class: "muted" }, [`Without an answer: ${q.default}`]));
    if (withTicket && q.ticket) lines.push(el("div", {}, [ticketLink(q.ticket), " ", el("span", { class: "muted" }, [q.summary ?? ""])]));
    if (ticket && canWrite) lines.push(answerForm(ticket, q));
    return el("li", {}, lines);
  }
  function answerForm(ticket, q) {
    const name = `answer-${ticket}-${q.id}`;
    let typed;
    const fields = [];
    const own = el("input", { type: "text", maxlength: "2000", placeholder: "Or answer in your own words", "aria-label": "Answer in your own words" });
    const picked = () => fields.flatMap((f) => f instanceof HTMLElement ? Array.from(f.querySelectorAll("input[type=radio]")) : []).find((r) => r.checked)?.value ?? "";
    if (q.answer_type === "choice" || q.answer_type === "yes_no") {
      const options = q.answer_type === "choice" ? q.options ?? [] : ["yes", "no"];
      fields.push(el("div", { class: "options", role: "radiogroup", "aria-label": q.text }, options.map((o) => el("label", { class: "option" }, [el("input", { type: "radio", name, value: o }), o]))), own);
      typed = () => own.value.trim() ? { kind: "other", raw: own.value } : { kind: "value", raw: picked() };
    } else if (q.answer_type === "number") {
      const n = el("input", { type: "number", step: "any", "aria-label": "Your answer, a number" });
      fields.push(n, own);
      typed = () => own.value.trim() ? { kind: "other", raw: own.value } : { kind: "value", raw: n.value };
    } else {
      const t = el("textarea", { rows: "3", maxlength: "2000", "aria-label": "Your answer" });
      fields.push(t);
      typed = () => ({ kind: "value", raw: t.value });
    }
    const note = el("input", { type: "text", maxlength: "1000", placeholder: "Note for the agent (optional)", "aria-label": "Note for the agent" });
    const send2 = el("button", { type: "submit" }, ["Send answer"]);
    const form = el("form", { class: "answer" }, [...fields, ...q.answer_type === "text" || !q.answer_type ? [] : [note], send2]);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const body = answerBody(q, typed(), note.value);
      if (typeof body === "string") {
        notice(body, true);
        return;
      }
      send2.disabled = true;
      try {
        const done = await tickets.answer(ticket, body);
        notice(done.resumed ? `Answered ${q.id}. The goal's next run has started.` : `Answered ${q.id}. The agent reads it on its next turn.`);
        await navigate();
      } catch (e) {
        fail("Answer", e);
        send2.disabled = false;
      }
    });
    return form;
  }
  function toggled(label, build) {
    const wrap = el("span", { class: "fb" });
    if (!canWrite) return wrap;
    const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, [label]);
    let form = null;
    open.addEventListener("click", () => {
      if (form) {
        form.remove();
        form = null;
        open.setAttribute("aria-expanded", "false");
        return;
      }
      const made = build();
      form = made.form;
      wrap.append(made.form);
      open.setAttribute("aria-expanded", "true");
      made.focus.focus();
    });
    wrap.append(open);
    return wrap;
  }
  function feedbackControl(ticket, target, label) {
    return toggled(label, () => {
      const category = el("select", { "aria-label": "What kind of feedback" }, FEEDBACK_CATEGORIES.map(([v, text2]) => el("option", { value: v }, [text2])));
      const text = el("textarea", { rows: "2", maxlength: "2000", placeholder: "What should change? Say the correction if you know it.", "aria-label": "Feedback" });
      const send2 = el("button", { type: "submit" }, ["Send feedback"]);
      const made = el("form", { class: "feedback" }, [category, text, send2]);
      made.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const said = text.value.trim();
        if (!said && category.value !== "good") {
          notice("Say what should change.", true);
          return;
        }
        send2.disabled = true;
        try {
          const done = await tickets.feedback(ticket, { target, category: category.value, ...said ? { text: said } : {} });
          notice(`Recorded ${done.feedback.id}. ${readWhen(done.resumed)}`);
          await navigate();
        } catch (e) {
          fail("Feedback", e);
          send2.disabled = false;
        }
      });
      return { form: made, focus: text };
    });
  }
  var readWhen = (resumed) => resumed ? "The goal's next run is starting and reads it." : "The agent reads it when its next turn on this ticket starts; nothing starts one now.";
  function commentControl(ticket, target, label) {
    return toggled(label, () => {
      const text = el("textarea", { rows: "2", maxlength: "2000", placeholder: "Anything the agent and the people on the ticket should know, such as a reply to something the agent asked in its answer. The agent reads it when its next turn starts.", "aria-label": "Comment" });
      const send2 = el("button", { type: "submit" }, ["Post comment"]);
      const made = el("form", { class: "feedback comment" }, [text, send2]);
      made.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const said = text.value.trim();
        if (!said) {
          notice("Write the comment first.", true);
          return;
        }
        send2.disabled = true;
        try {
          const done = await tickets.comment(ticket, { ...target ? { target } : {}, text: said });
          notice(`Posted comment ${done.comment.id}. ${readWhen(done.resumed)}`);
          await navigate();
        } catch (e) {
          fail("Comment", e);
          send2.disabled = false;
        }
      });
      return { form: made, focus: text };
    });
  }
  function statusControl(t) {
    const closing = t.status !== "done";
    const reopenable = t.status === "done" || t.status === "blocked";
    const one = (close) => toggled(close ? "Close this ticket" : "Reopen this ticket", () => {
      const reason2 = el("input", { type: "text", maxlength: "500", placeholder: close ? "Why it is finished (optional)" : "Why it needs more work (required)", "aria-label": close ? "Reason for closing" : "Reason for reopening" });
      const send2 = el("button", { type: "submit", class: close ? "danger" : "" }, [close ? `Close ${t.id}` : `Reopen ${t.id}`]);
      const made = el("form", { class: "feedback status" }, [reason2, send2]);
      made.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const why = reason2.value.trim();
        if (!close && why.length < 3) {
          notice("Say why it is being reopened (3 characters or more).", true);
          return;
        }
        send2.disabled = true;
        try {
          const done = close ? await tickets.close(t.id, why) : await tickets.reopen(t.id, why);
          notice(close ? `Closed ${done.ticket.id}.` : `Reopened ${done.ticket.id}. Send a message in its thread, or answer here, to continue.`);
          await navigate();
        } catch (e) {
          if (e instanceof ApiError && e.status === 403) notice(`Only ${t.id}'s owner or an admin can ${close ? "close" : "reopen"} it.`, true);
          else fail(close ? "Close" : "Reopen", e);
          send2.disabled = false;
        }
      });
      return { form: made, focus: reason2 };
    });
    return el("p", { class: "actions" }, [
      ...closing ? [one(true)] : [],
      ...reopenable ? [one(false)] : [],
      commentControl(t.id, null, "Comment")
    ]);
  }
  function approveButton(ticket) {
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
  function goalChip(t) {
    const badge = goalBadge(t.goal_status, t.goal_note);
    if (badge) return el("span", { class: `chip goal ${badge.tone}`, title: badge.text }, [`Goal: ${badge.label}`]);
    return t.goal_state ? el("span", { class: "chip" }, [`goal ${t.goal_state}`]) : null;
  }
  function renderGoals(data) {
    const goals = data.goals ?? [];
    view.append(card("Goals on your open tickets", [goals.length ? el("ul", { class: "plain" }, goals.map((g) => {
      const chip = goalChip(g);
      const waits = g.waiting ?? true;
      return el("li", {}, [
        el("div", {}, [...chip ? [chip, " "] : [], ticketLink(g.id), " ", g.summary]),
        el("div", { class: "muted" }, [waits ? goalWait(g.goal_state) : goalBadge(g.goal_status, g.goal_note)?.text ?? ""]),
        ...canWrite && g.goal_state === "planning" ? [el("p", { class: "actions" }, [approveButton(g.id)])] : []
      ]);
    })) : empty("You have no goals on open tickets.")], goals.length));
  }
  function renderApprovals(data) {
    view.append(card("Approvals", [
      data.approvals.length ? el("ul", { class: "plain" }, data.approvals.map((a) => el("li", {}, [
        el("div", {}, [el("b", {}, [a.id]), " ", a.tool ?? ""]),
        el("div", { class: "muted" }, [a.title ?? a.detail ?? ""])
      ]))) : empty("No approval is waiting on you."),
      ...data.approvals.length ? [el("p", { class: "muted" }, ["Decide these in Discord with /approvals."])] : []
    ], data.approvals.length));
  }
  function renderInbox(data) {
    const nothing = !data.questions.length && !data.proposals.length && !data.blocked.length;
    if (nothing) view.append(el("section", {}, [el("h2", {}, ["Inbox"]), empty("No question, close proposal or blocker is waiting on you.")]));
    if (data.questions.length) {
      view.append(card("Questions for you", [
        el("ul", { class: "plain" }, data.questions.map((q) => questionItem(q, true))),
        ...canWrite ? [] : [el("p", { class: "muted" }, ["Answering needs operator access. Reply in the ticket's Discord thread."])]
      ], data.questions.length));
    }
    if (data.proposals.length) {
      view.append(card("Close proposals on your tickets", [el("ul", { class: "plain" }, data.proposals.map((p) => el("li", {}, [
        el("div", {}, [ticketLink(p.id), " ", p.summary]),
        el("div", { class: "muted" }, [`Proposed ${whenLabel(p.close_proposed_at)} by ${p.close_proposed_by}`])
      ])))], data.proposals.length));
    }
    if (data.blocked.length) {
      view.append(card("Your blocked tickets", [el("ul", { class: "plain" }, data.blocked.map((b) => el("li", {}, [
        el("div", {}, [ticketLink(b.id), " ", b.summary]),
        el("div", { class: "muted" }, [b.blockers.join("; ")])
      ])))], data.blocked.length));
    }
  }
  async function showInbox(which, mine) {
    const data = await tickets.inbox();
    if (mine !== generation) return;
    showCounts(data);
    clear(view);
    if (which === "goals") renderGoals(data);
    else if (which === "approvals") renderApprovals(data);
    else renderInbox(data);
  }
  function chips(t) {
    const c = t.counts;
    const out = [];
    if (c?.questions) out.push(el("span", { class: "chip hot" }, [`${c.questions} question${c.questions === 1 ? "" : "s"}`]));
    if (c?.feedback) out.push(el("span", { class: "chip hot" }, [`${c.feedback} feedback`]));
    if (c?.comments) out.push(el("span", { class: "chip hot" }, [`${c.comments} unread comment${c.comments === 1 ? "" : "s"}`]));
    if (c?.files) out.push(el("span", { class: "chip" }, [`${c.files} file${c.files === 1 ? "" : "s"}`]));
    const goal = goalChip(t);
    if (goal) out.push(goal);
    if (t.matched) out.push(el("span", { class: "chip" }, [`matched ${kindLabel(t.matched).toLowerCase()}`]));
    return el("div", { class: "chips" }, out);
  }
  function listRow(t) {
    const row = el("tr", { class: "link" }, [
      el("td", { class: "num" }, [ticketLink(t.id)]),
      el("td", {}, [el("div", {}, [t.summary]), ...t.snippet ? [el("div", { class: "muted" }, [t.snippet])] : [], chips(t)]),
      el("td", {}, [pill(t)]),
      el("td", { class: "num muted" }, [whenLabel(t.last_turn ?? t.opened)])
    ]);
    row.addEventListener("click", (ev) => {
      if (!(ev.target instanceof HTMLAnchorElement)) location.hash = `#/t/${encodeURIComponent(t.id)}`;
    });
    return row;
  }
  async function showList(route, mine) {
    clear(view);
    const search = el("input", { type: "search", name: "q", maxlength: "300", placeholder: "Search summaries, notes, questions, file names", value: route.q, "aria-label": "Search tickets" });
    const status = el("select", { name: "status", "aria-label": "Status" }, [["open", "Open"], ["proposed", "Close proposed"], ["all", "All, including closed"]].map(([v, label]) => el("option", { value: v ?? "" }, [label ?? ""])));
    status.value = route.status;
    const form = el("form", { class: "filters" }, [search, status, el("button", { type: "submit" }, ["Search"])]);
    const go = () => {
      location.hash = `#/tickets?${new URLSearchParams({ status: status.value, ...search.value.trim() ? { q: search.value.trim() } : {} }).toString()}`;
    };
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      go();
    });
    status.addEventListener("change", go);
    const body = el("tbody");
    const more = el("button", { class: "quiet", type: "button" }, ["Load more"]);
    const count = el("p", { class: "muted" }, ["Loading\u2026"]);
    view.append(el("section", {}, [
      el("h2", {}, ["Tickets"]),
      form,
      el("div", { class: "table-wrap" }, [el("table", {}, [el("thead", {}, [el("tr", {}, ["Ticket", "Summary", "Status", "Last activity"].map((h) => el("th", {}, [h])))]), body])]),
      count,
      more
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
      } catch (e) {
        fail("Tickets", e);
        count.textContent = "Could not load tickets.";
      } finally {
        more.disabled = false;
      }
    };
    more.addEventListener("click", () => void load());
    await load();
  }
  function milestones(t, goal) {
    const ticket = t.id;
    const chip = goalChip(t);
    const status = chip ? [el("p", { class: "goal-status" }, [chip, " ", goalBadge(t.goal_status, t.goal_note)?.text ?? ""])] : [];
    if (!goal) return t.goal_state ? card("Milestones", [...status, empty("Milestones are shown to the goal's owner and admins.")]) : null;
    return card("Milestones", [
      ...status,
      el("ol", { class: "plain rail" }, goal.criteria.map((c, i) => el("li", {}, [
        el("span", { class: `step ${c.status}`, title: c.status }, [String(i + 1)]),
        el("div", {}, [el("div", {}, [c.description]), el("div", { class: "muted" }, [[c.status, c.kind === "human" ? "needs a person" : "", c.note].filter(Boolean).join(" \xB7 ")]), el("div", { class: "sub" }, [feedbackControl(ticket, { milestone: `m${i + 1}` }, "Give feedback on this milestone"), " \xB7 ", commentControl(ticket, { milestone: `m${i + 1}` }, "Comment")])])
      ]))),
      ...canWrite && goal.state === "planning" ? [el("p", { class: "actions" }, [approveButton(ticket)]), el("p", { class: "muted" }, ["To change the plan first, post a comment or milestone feedback and ask the agent to revise it."])] : []
    ]);
  }
  function extractButton(ticket, parent, m) {
    if (!canWrite || m.dir || m.size === 0) return "";
    const b = el("button", { class: "link", type: "button" }, ["Extract"]);
    b.addEventListener("click", async () => {
      b.disabled = true;
      b.textContent = "Extracting\u2026";
      try {
        const done = await tickets.extract(ticket, parent, m.path);
        notice(`${m.path} is now a file on this ticket (${done.file.sha256.slice(0, 12)}).`);
        await navigate();
      } catch (e) {
        fail("Extract", e);
        b.disabled = false;
        b.textContent = "Extract";
      }
    });
    return b;
  }
  function members(ticket, parent, title, rows) {
    if (!rows.length) return [];
    return [...title ? [el("h3", {}, [title])] : [], el("div", { class: "table-wrap" }, [el("table", {}, [el("tbody", {}, rows.map((m) => el("tr", {}, [
      el("td", { class: "mono" }, [m.path + (m.dir ? "/" : "")]),
      el("td", { class: "num muted" }, [m.dir ? "" : sizeLabel(m.size)]),
      el("td", { class: "num" }, [extractButton(ticket, parent, m)])
    ])))])])];
  }
  function analysisPart(ticket, detail) {
    const size = detail.file.size;
    const state = detail.analysis?.state ?? "absent";
    const out = [el("h3", {}, ["Code analysis"]), el("p", { class: state === "failed" ? "bad" : "muted" }, [analysisLabel(detail.analysis, size)])];
    const startable = canWrite && (size === void 0 || size <= ANALYSIS_LIMIT) && ["absent", "failed", "replaced"].includes(state);
    if (startable) {
      const b = el("button", { class: "quiet", type: "button" }, [state === "absent" ? "Analyse its code" : "Analyse it again"]);
      b.addEventListener("click", async () => {
        b.disabled = true;
        try {
          await tickets.analyze(ticket, detail.file.sha256);
          notice("Code analysis has started. It runs in the background; the file shows as analyzed when it is ready.");
          await navigate();
        } catch (e) {
          fail("Code analysis", e);
          b.disabled = false;
        }
      });
      out.push(b);
    }
    return el("div", {}, out);
  }
  function triageBody(ticket, detail) {
    const state = detail.triage.state;
    const r = detail.triage.result;
    const parent = detail.file.sha256;
    if (state !== "done" || !r) {
      const said = {
        queued: "Triage is queued. A large file takes several minutes.",
        running: "Triage is running. A large file takes several minutes.",
        failed: "Triage failed.",
        absent: "Triage has not been run on this file.",
        unavailable: detail.triage.why ?? "Triage is not available for this file."
      };
      return el("div", { class: "triage" }, [el("p", { class: "muted" }, [said[state] ?? `Triage: ${state}.`]), analysisPart(ticket, detail)]);
    }
    const out = [el("p", { class: "kv" }, [el("b", {}, ["Type: "]), r.type ?? "unknown"]), analysisPart(ticket, detail)];
    if (r.entropy) {
      out.push(
        el("h3", {}, ["Entropy across the file"]),
        el("div", { class: "emap", role: "img", "aria-label": `Entropy map, mean ${r.entropy.mean} of 8, ${Math.round(r.entropy.high_share * 100)}% of samples high` }, r.entropy.windows.map((w) => el("span", { class: `e${entropyStep(w.entropy)}`, title: `offset ${w.offset}: ${w.entropy}` }))),
        el("p", { class: "muted" }, [`Mean ${r.entropy.mean} of 8. ${Math.round(r.entropy.high_share * 100)}% of the samples are high (7.2 or more), which suggests compressed or encrypted data and proves neither.`])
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
          el("ul", { class: "plain strings" }, got.shown.map((s) => el("li", {}, [el("span", { class: "mono" }, [s.value]), " ", el("span", { class: "mono muted" }, [s.at])])))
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
  function fileItem(ticket, f) {
    const expired = Boolean(f.expires) && new Date(f.expires ?? "") < /* @__PURE__ */ new Date();
    const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, ["Show triage and analysis"]);
    const item = el("li", {}, [
      el("div", {}, [
        f.name ?? "(unnamed)",
        " ",
        el("span", { class: "pill" }, [expired ? "expired" : f.state ?? ""]),
        ...f.analysis && !expired ? [" ", el("span", { class: "pill" }, [`code ${f.analysis}`])] : []
      ]),
      el("div", { class: "muted" }, [[sizeLabel(f.size), (f.declared ?? "").replace("_", " "), f.parent ? `extracted from ${f.parent.slice(0, 12)}` : "", f.expires ? `${expired ? "deleted after" : "kept until"} ${f.expires.slice(0, 10)}` : ""].filter(Boolean).join(" \xB7 ")]),
      el("div", { class: "mono muted" }, [f.sha256]),
      el("div", {}, [open])
    ]);
    let shown = null;
    open.addEventListener("click", async () => {
      if (shown) {
        shown.remove();
        shown = null;
        open.textContent = "Show triage and analysis";
        open.setAttribute("aria-expanded", "false");
        return;
      }
      open.disabled = true;
      try {
        shown = triageBody(ticket, await (canWrite ? tickets.triage : tickets.file)(ticket, f.sha256));
        item.append(shown);
        open.textContent = "Hide triage and analysis";
        open.setAttribute("aria-expanded", "true");
      } catch (e) {
        fail("Triage", e);
      } finally {
        open.disabled = false;
      }
    });
    return item;
  }
  function remembered(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }
  function remember(key, upload) {
    try {
      if (upload) window.localStorage.setItem(key, upload);
      else window.localStorage.removeItem(key);
    } catch {
    }
  }
  function uploadForm(ticket) {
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
    pause.addEventListener("click", () => {
      stop = true;
      pause.disabled = true;
    });
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const file = picker.files?.[0];
      if (!file) {
        notice("Choose a file first.", true);
        return;
      }
      if (file.size === 0) {
        notice("That file is empty.", true);
        return;
      }
      const key = resumeKey(ticket, file);
      stop = false;
      uploading = true;
      start.disabled = picker.disabled = declared.disabled = true;
      pause.hidden = bar.hidden = false;
      pause.disabled = false;
      try {
        let target = { url: "", chunk: 0, size: file.size };
        const earlier = remembered(key);
        const saved = earlier ? JSON.parse(earlier) : null;
        let upload = saved?.upload ?? "";
        if (saved) target = { url: `/uploads/${saved.upload}`, chunk: saved.chunk, size: file.size };
        const begin = async () => {
          const opened = await tickets.openUpload(ticket, file.name, file.size, declared.value);
          upload = opened.upload;
          target = { url: opened.url, chunk: opened.chunk, size: opened.size };
          remember(key, JSON.stringify({ upload, chunk: opened.chunk }));
        };
        if (!saved) await begin();
        const run = () => send(file, target, (p) => {
          bar.value = p.size ? p.sent / p.size : 0;
          status.textContent = `Sending ${progressLabel(p.sent, p.size)}`;
        }, { stop: () => stop });
        try {
          await run();
        } catch (e) {
          if (!(saved && e instanceof UploadError && e.status === 404)) throw e;
          await begin();
          await run();
        }
        status.textContent = "Checking the file and adding it to the ticket\u2026";
        const done = await tickets.registerFile(ticket, upload);
        remember(key, null);
        uploading = false;
        notice(done.triage === "unavailable" ? `${file.name} is on the ticket.` : `${file.name} is on the ticket. Triage has started.`);
        await navigate();
      } catch (e) {
        if (e instanceof UploadError && e.message === "paused") status.textContent = "Paused. Choose the same file and press Upload to continue where it stopped.";
        else {
          status.textContent = "The upload stopped. Choose the same file and press Upload to continue.";
          fail("Upload", e);
        }
      } finally {
        uploading = false;
        start.disabled = picker.disabled = declared.disabled = false;
        pause.hidden = true;
      }
    });
    return form;
  }
  function turnBody(turn) {
    const flag = (id) => {
      const claim = claimIndex(id);
      return claim === void 0 ? [] : [el("div", {}, [feedbackControl(turn.ticket, { rid: turn.rid, claim }, "Flag this claim")])];
    };
    const b = turn.body;
    const out = [
      el("div", { class: "muted" }, [[`asked by ${b.asked_by ?? "unknown"}`, `${b.tokens_in ?? 0} tokens in`, `${b.tokens_out ?? 0} out`].join(" \xB7 ")]),
      el("h3", {}, ["Question"]),
      el("pre", {}, [b.question ?? ""])
    ];
    const tools = b.trace?.tools ?? [];
    if (tools.length) {
      out.push(el("h3", {}, [`Tool calls (${tools.length})`]), el("div", { class: "table-wrap" }, [el("table", {}, [el("tbody", {}, tools.map((t) => el("tr", {}, [
        el("td", { class: "num" }, [String(t.seq)]),
        el("td", { class: "mono" }, [t.name]),
        el("td", { class: "mono muted" }, [t.args]),
        el("td", { class: t.outcome === "ok" ? "ok" : "bad" }, [t.outcome]),
        el("td", { class: "num muted" }, [`${t.ms} ms`])
      ])))])]));
    }
    const verdicts = b.trace?.verdicts ?? [];
    if (verdicts.length) {
      out.push(el("h3", {}, [`Claims checked (${verdicts.length})`]), el("ul", { class: "plain" }, verdicts.map((v) => el("li", {}, [
        el("span", { class: "pill" }, [v.verdict]),
        " ",
        v.sentence,
        ...v.because ? [el("div", { class: "muted" }, [v.because])] : [],
        ...flag(v.claim)
      ]))));
    }
    out.push(el("h3", {}, ["Answer"]), el("pre", {}, [b.answer ?? ""]));
    return el("div", { class: "turn" }, out);
  }
  function nowCard(detail) {
    const t = detail.ticket;
    const lines = nowLines({
      activity: detail.activity ?? null,
      goal_state: t.goal_state,
      questions: t.record.questions.length,
      unread: t.record.feedback.length + (t.record.unread_comments?.length ?? 0),
      last_turn: t.record.last_turn?.at ?? null,
      status: t.status,
      close_proposed_at: t.close_proposed_at
    });
    return el("ul", { class: "plain now", "aria-live": "polite" }, lines.map((l) => el("li", { class: l.tone }, [l.text])));
  }
  function eventItem(ref2, e, seen) {
    const item = el("li", { class: "event" }, [
      el("div", {}, [el("span", { class: "pill" }, [kindLabel(e.kind)])]),
      el("div", { class: "said" }, [eventSummary(e) || " "]),
      el("div", { class: "sub muted" }, [`#${e.seq} \xB7 ${whenLabel(e.at)} UTC \xB7 ${e.actor}`])
    ]);
    const state = readState(e, seen.unread, seen.read, seen.reading);
    if (state) item.append(el("div", { class: `sub seen ${state.seen}` }, [state.text]));
    const rid = typeof e.payload["rid"] === "string" ? e.payload["rid"] : "";
    if (e.kind === "turn" && rid) {
      const open = el("button", { class: "link", type: "button", "aria-expanded": "false" }, ["Show what the agent was asked and answered"]);
      let shown = null;
      open.addEventListener("click", async () => {
        if (shown) {
          shown.remove();
          shown = null;
          open.textContent = "Show what the agent was asked and answered";
          open.setAttribute("aria-expanded", "false");
          return;
        }
        open.disabled = true;
        try {
          shown = turnBody(await tickets.turn(ref2, rid));
          item.append(shown);
          open.textContent = "Hide the turn";
          open.setAttribute("aria-expanded", "true");
        } catch (err) {
          if (err instanceof ApiError && err.status === 403) notice("Only the person who asked, the ticket's owner or an admin can open this turn.", true);
          else if (err instanceof ApiError && err.status === 404) notice("This turn's stored copy is gone; the event is all that remains.", true);
          else fail("Turn", err);
        } finally {
          open.disabled = false;
        }
      });
      item.append(el("div", { class: "sub" }, [open, " \xB7 ", feedbackControl(ref2, { rid }, "Give feedback on this turn"), " \xB7 ", commentControl(ref2, { rid }, "Comment")]));
    } else if (!["comment", "feedback", "feedback_consumed"].includes(e.kind)) {
      item.append(el("div", { class: "sub" }, [feedbackControl(ref2, { seq: e.seq }, "Give feedback on this step"), " \xB7 ", commentControl(ref2, { seq: e.seq }, "Comment")]));
    }
    return item;
  }
  async function showTicket(ref2, mine) {
    const [detail, page] = await Promise.all([tickets.get(ref2), tickets.older(ref2, Number.MAX_SAFE_INTEGER)]);
    if (mine !== generation) return;
    clear(view);
    const t = detail.ticket;
    let now = nowCard(detail);
    const seen = { unread: new Set([...t.record.feedback, ...t.record.unread_comments ?? []].map((f) => f.id)), read: /* @__PURE__ */ new Map(), reading: detail.activity?.reading ?? [] };
    const head = el("section", {}, [
      el("h2", {}, [`${t.id}: ${t.summary}`]),
      el("p", { class: "meta" }, [pill(t), " ", el("span", { class: "muted" }, [`${t.category} \xB7 opened ${whenLabel(t.opened)} UTC by ${t.requester}`])]),
      now,
      el("p", { class: "kv" }, [el("b", {}, ["Done when: "]), t.exit_criteria]),
      ...t.success_definition ? [el("p", { class: "kv" }, [el("b", {}, ["Success: "]), t.success_definition])] : [],
      ...t.constraints.map((c) => el("p", { class: "kv" }, [el("b", {}, ["Constraint: "]), c])),
      ...t.blockers.map((b) => el("p", { class: "kv bad" }, [el("b", {}, ["Blocked: "]), b])),
      ...t.close_proposed_at && t.status !== "done" ? [el("p", { class: "kv" }, [el("b", {}, ["Close proposed: "]), `${whenLabel(t.close_proposed_at)} UTC by ${t.close_proposed_by}`])] : [],
      ...t.context ? [el("details", {}, [el("summary", {}, ["Current context, as the agent reads it"]), el("pre", { class: "context" }, [t.context])])] : [],
      ...canWrite ? [statusControl(t)] : []
    ]);
    const list = el("ul", { class: "plain" });
    let newest = 0;
    let oldest = Number.MAX_SAFE_INTEGER;
    const add = (events, atTop) => {
      const ordered = atTop ? [...events].sort((a, b) => a.seq - b.seq) : events;
      readIndex(events, seen.read);
      for (const e of ordered) {
        newest = Math.max(newest, e.seq);
        oldest = Math.min(oldest, e.seq);
        const node = eventItem(t.id, e, seen);
        if (atTop) list.prepend(node);
        else list.append(node);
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
      } catch (e) {
        fail("Events", e);
      } finally {
        older.disabled = false;
      }
    });
    const timeline = card("Timeline", [page.events.length ? list : empty("No events."), older]);
    const record = t.record;
    const side = [];
    const rail = milestones(t, detail.goal);
    if (rail) side.push(rail);
    side.push(card("Open questions", [record.questions.length ? el("ul", { class: "plain" }, record.questions.map((q) => questionItem(q, false, t.id))) : empty("None.")], record.questions.length));
    side.push(card("Files", [
      record.files.length ? el("ul", { class: "plain" }, record.files.map((f) => fileItem(t.id, f))) : empty("None."),
      ...canWrite && t.status !== "done" ? [uploadForm(t.id)] : []
    ], record.files.length));
    if (record.feedback.length) {
      side.push(card("Feedback the agent has not read", [el("ul", { class: "plain" }, record.feedback.map((f) => el("li", {}, [
        el("div", {}, [el("b", {}, [f.id]), " ", el("span", { class: "pill" }, [f.category.replace("_", " ")]), " ", f.text ?? ""]),
        el("div", { class: "muted" }, [[feedbackTarget(f), f.by ?? ""].filter(Boolean).join(" \xB7 ")])
      ])))], record.feedback.length));
    }
    const waiting = record.unread_comments ?? [];
    if (waiting.length) {
      side.push(card("Comments the agent has not read", [el("ul", { class: "plain" }, waiting.map((c) => el("li", {}, [
        el("div", {}, [el("b", {}, [c.id]), " ", c.text ?? ""]),
        el("div", { class: "muted" }, [[feedbackTarget(c) || "the whole ticket", c.by ?? ""].filter(Boolean).join(" \xB7 ")])
      ])))], waiting.length));
    }
    view.append(head, el("div", { class: "columns" }, [el("div", {}, [timeline]), el("div", {}, side)]));
    refresher = window.setInterval(async () => {
      if (document.hidden || mine !== generation) return;
      try {
        const fresh = nowCard(await tickets.get(t.id));
        if (mine !== generation) return;
        now.replaceWith(fresh);
        now = fresh;
      } catch {
      }
      if (editing()) return;
      try {
        const fresh = await tickets.newer(t.id, newest);
        if (mine !== generation || !fresh.events.length) return;
        if (!page.events.length || fresh.events.some((e) => e.kind !== "turn")) {
          void navigate();
          return;
        }
        add(fresh.events, true);
      } catch {
      }
    }, REFRESH_MS);
  }
  function editing() {
    if (uploading || view.querySelector("form.feedback, .triage")) return true;
    if (document.activeElement instanceof HTMLElement && document.activeElement.closest("form.answer")) return true;
    return Array.from(view.querySelectorAll("form.answer input, form.answer textarea")).some((f) => f instanceof HTMLInputElement && f.type === "radio" ? f.checked : f.value.trim() !== "");
  }
  async function navigate() {
    const mine = ++generation;
    if (refresher !== void 0) {
      window.clearInterval(refresher);
      refresher = void 0;
    }
    const route = parseRoute(location.hash);
    drawNav("tickets", sectionOf(route.view));
    try {
      if (route.view === "inbox" || route.view === "goals" || route.view === "approvals") {
        clear(view);
        view.append(empty("Loading\u2026"));
        await showInbox(route.view, mine);
      } else {
        void tickets.inbox().then(showCounts, () => void 0);
        if (route.view === "list") await showList(route, mine);
        else {
          clear(view);
          view.append(empty("Loading\u2026"));
          await showTicket(route.ref, mine);
        }
      }
    } catch (e) {
      if (mine !== generation) return;
      clear(view);
      const gone = e instanceof ApiError && e.status === 404;
      view.append(el("section", {}, [el("h2", {}, [gone ? "No such ticket" : "Could not load this page"]), empty(gone ? "Check the ticket number." : "Try again in a moment."), el("p", {}, [el("a", { href: "#/tickets" }, ["All tickets"])])]));
      if (!gone) fail("Load", e);
    }
  }
  async function main() {
    window.addEventListener("hashchange", () => void navigate());
    try {
      const a = await api.account();
      canWrite = a.tier === "operator" || a.tier === "admin";
      document.getElementById("who").textContent = `${a.email} \xB7 ${a.tier ?? "no tier"}`;
    } catch (e) {
      fail("Account", e);
    }
    void navigate();
  }
  void main();
})();
