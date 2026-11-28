// The chat panel: one session's conversation, the turn in flight with its tool calls as
// they land, inline approvals, and a composer. State comes from the extension; this script
// only renders it and posts the owner's actions back.

import { checkedCounts } from "../src/model/transcript";
import { totalMs } from "../src/model/waterfall";
import { el, fmtMs, fmtTime, renderMarkdown, renderMeta, renderVerdictBar, renderWaterfall, statePill, toolChip } from "./ui";

interface VsCodeApi {
  postMessage(msg: unknown): void;
  getState(): unknown;
  setState(s: unknown): void;
}
declare function acquireVsCodeApi(): VsCodeApi;

type ToolCall = { seq: number; name: string; args: string; outcome: string; ms: number; finished: string | null };
type Message = {
  role: "user" | "agent" | "system";
  text: string;
  at: string;
  rid?: string;
  state?: string;
  stopReason?: string | null;
  tools?: ToolCall[];
  review?: Record<string, unknown> | null;
};
type Approval = { id: string; title: string; detail: string; lang: string | null; record: string | null; answered?: boolean | null };
type Live = { rid: string; started: string; tools: { name: string; args: string; outcome: string; fresh?: boolean }[]; approvals: Approval[]; resumed: number };

const vscode = acquireVsCodeApi();
const root = document.getElementById("app") as HTMLElement;

let name = "";
let state = "idle";
let transcript: Message[] = [];
let live: Live | null = null;
let draft = (vscode.getState() as { draft?: string } | null)?.draft ?? "";
const openTools = new Set<string>();

const feed = el("div", "feed");
const topTitle = el("h1", "title");
const topState = el("span");
const topRid = el("span", "label");
const textarea = el("textarea");
const send = el("button", "primary", "Send ⏎");
const cancel = el("button", "danger", "Cancel turn");
const hint = el("div", "hint");

function link(href: string): void {
  vscode.postMessage({ type: "openExternal", url: href });
}

function layout(): void {
  const chat = el("div", "chat");
  const top = el("div", "topbar");
  const traceBtn = el("button", undefined, "Trace");
  traceBtn.title = "Open the current turn's trace";
  traceBtn.onclick = () => vscode.postMessage({ type: "openTrace" });
  const clearBtn = el("button", undefined, "Clear");
  clearBtn.title = "Forget this session's local transcript (the session on the server is untouched)";
  clearBtn.onclick = () => vscode.postMessage({ type: "clear" });
  top.append(topTitle, topState, topRid, el("div", "spacer"), traceBtn, clearBtn);

  const composer = el("div", "composer");
  const box = el("div", "box");
  textarea.rows = 2;
  textarea.placeholder = "Ask the agent…";
  textarea.setAttribute("aria-label", "Message to the agent");
  textarea.value = draft;
  textarea.oninput = () => {
    draft = textarea.value;
    vscode.setState({ draft });
    grow();
  };
  textarea.onkeydown = (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      submit();
    }
  };
  send.onclick = submit;
  cancel.onclick = () => vscode.postMessage({ type: "cancel" });
  box.append(textarea, send, cancel);
  hint.append(el("span", undefined, "Ctrl/⌘+Enter to send · tools, approvals and the claim check stream in below"), el("span", undefined, ""));
  composer.append(box, hint);
  chat.append(top, feed, composer);
  root.replaceChildren(chat);
}

function grow(): void {
  textarea.style.height = "auto";
  textarea.style.height = `${Math.min(220, textarea.scrollHeight)}px`;
}

function submit(): void {
  const text = textarea.value.trim();
  if (!text || busy()) return;
  vscode.postMessage({ type: "send", text });
  textarea.value = "";
  draft = "";
  vscode.setState({ draft });
  grow();
}

function busy(): boolean {
  return state === "running" || state === "awaiting_approval";
}

function renderTop(): void {
  topTitle.textContent = name;
  topState.replaceChildren(statePill(state));
  topRid.textContent = live?.rid ? `rid ${live.rid.slice(0, 12)}` : "";
  send.disabled = busy();
  cancel.style.display = busy() ? "" : "none";
  textarea.disabled = busy();
  textarea.placeholder = busy() ? "The agent is working… (cancel to interrupt)" : "Ask the agent…";
}

function messageNode(m: Message): HTMLElement {
  const node = el("div", `msg ${m.role}`);
  const who = el("div", "who");
  who.append(el("span", undefined, m.role === "user" ? "you" : m.role === "agent" ? "titus" : "system"), el("span", "dim", fmtTime(m.at)));
  if (m.role === "agent" && m.rid) {
    const t = el("a", "link", "trace");
    t.onclick = () => vscode.postMessage({ type: "openTrace", rid: m.rid });
    who.append(t);
  }
  node.append(who);
  const body = el("div", "body");
  if (m.role === "user") body.textContent = m.text;
  else {
    const { body: md, meta } = renderMarkdown(m.text || (m.state === "cancelled" ? "The turn was cancelled." : "(no answer)"), link);
    body.append(md);
    const counts = checkedCounts(m.text) as Record<string, number>;
    const reviewCounts = (m.review ?? {}) as Record<string, number>;
    const verdicts = renderVerdictBar(Object.keys(reviewCounts).length ? reviewCounts : counts);
    if (verdicts) body.append(verdicts);
    const metaNode = renderMeta(meta, link);
    if (metaNode) body.append(metaNode);
    if (m.tools?.length) body.append(toolsBlock(m));
    if (m.state && m.state !== "done") {
      const row = el("div", "meta-row");
      row.append(statePill(m.state));
      if (m.stopReason) row.append(el("span", "dim", m.stopReason));
      body.append(row);
    }
  }
  node.append(body);
  return node;
}

function toolsBlock(m: Message): HTMLElement {
  const tools = m.tools ?? [];
  const key = m.rid ?? m.at;
  const wrap = el("div", `tools-row${openTools.has(key) ? " open" : ""}`);
  const head = el("div", "tools-head");
  head.tabIndex = 0;
  head.setAttribute("role", "button");
  head.append(el("span", "caret label", "▶"), el("span", "label", `${tools.length} tool call${tools.length === 1 ? "" : "s"} · ${fmtMs(totalMs(tools))}`));
  const chips = el("div");
  for (const t of tools) chips.append(toolChip(t));
  const detail = el("div", "tools-detail");
  detail.append(renderWaterfall(tools, true));
  const toggle = () => {
    if (openTools.has(key)) openTools.delete(key);
    else openTools.add(key);
    wrap.classList.toggle("open");
  };
  head.onclick = toggle;
  head.onkeydown = (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggle();
    }
  };
  wrap.append(head, chips, detail);
  return wrap;
}

function liveNode(l: Live): HTMLElement {
  const box = el("div", "live");
  box.append(el("div", "scan"));
  const status = el("div", "status");
  const pending = l.approvals.filter((a) => a.answered === undefined || a.answered === null);
  status.append(document.createTextNode(pending.length ? "awaiting your approval" : l.tools.length ? `working · ${l.tools.length} tool call${l.tools.length === 1 ? "" : "s"}` : "thinking"));
  status.append(el("span", "cursor"));
  box.append(status);
  const chips = el("div");
  for (const t of l.tools) chips.append(toolChip(t, t.fresh));
  box.append(chips);
  for (const a of l.approvals) box.append(approvalNode(a));
  return box;
}

function approvalNode(a: Approval): HTMLElement {
  const done = a.answered !== undefined && a.answered !== null;
  const card = el("div", `approval${done ? " answered" : ""}`);
  card.append(el("div", "t", a.title || "Approval"));
  if (a.detail) card.append(el("pre", "code", a.detail));
  const row = el("div", "row");
  if (done) row.append(el("span", "label", a.answered ? "approved" : "declined"));
  else {
    const yes = el("button", "go", "Approve");
    const no = el("button", "danger", "Decline");
    yes.onclick = () => {
      yes.disabled = no.disabled = true;
      vscode.postMessage({ type: "decide", id: a.id, approve: true });
    };
    no.onclick = () => {
      yes.disabled = no.disabled = true;
      vscode.postMessage({ type: "decide", id: a.id, approve: false });
    };
    row.append(yes, no);
  }
  if (a.record) row.append(el("span", "dim", `record ${a.record}`));
  card.append(row);
  return card;
}

function renderFeed(): void {
  const atBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 60;
  feed.replaceChildren();
  if (!transcript.length && !live) {
    const empty = el("div", "empty-state");
    empty.append(el("div", "big", "TITUS//LINK"), el("p", undefined, `Session "${name}" is ready. Ask a research question; tool calls, approvals and the claim check appear here as they happen.`));
    feed.append(empty);
  }
  for (const m of transcript) feed.append(messageNode(m));
  if (live) feed.append(liveNode(live));
  if (atBottom) feed.scrollTop = feed.scrollHeight;
  for (const t of live?.tools ?? []) t.fresh = false;
}

function render(): void {
  renderTop();
  renderFeed();
}

// A VS Code webview: only the extension host holds this window (CSP default-src 'none', no
// frames), and each message is read by type, never evaluated.
// nosemgrep: javascript.browser.security.insufficient-postmessage-origin-validation.insufficient-postmessage-origin-validation
window.addEventListener("message", (event: MessageEvent<Record<string, unknown>>) => {
  const d = event.data;
  switch (d["type"]) {
    case "init":
      name = String(d["name"]);
      state = String(d["state"] ?? "idle");
      transcript = (d["transcript"] as Message[]) ?? [];
      live = (d["live"] as Live | null) ?? null;
      render();
      feed.scrollTop = feed.scrollHeight;
      if (!busy()) textarea.focus();
      break;
    case "state":
      state = String(d["state"]);
      if (!busy()) live = null;
      render();
      if (!busy()) textarea.focus();
      break;
    case "live":
      live = (d["live"] as Live | null) ?? null;
      if (live) state = live.approvals.some((a) => a.answered === undefined || a.answered === null) ? "awaiting_approval" : "running";
      render();
      break;
    case "transcript":
      transcript = (d["transcript"] as Message[]) ?? [];
      render();
      break;
    case "error": {
      const err = el("div", "msg system");
      const body = el("div", "body", String(d["message"] ?? "error"));
      err.append(body);
      feed.append(err);
      feed.scrollTop = feed.scrollHeight;
      break;
    }
  }
});

layout();
grow();
vscode.postMessage({ type: "ready" });
