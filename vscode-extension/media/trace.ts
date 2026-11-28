// The trace page: one turn — header stats, approvals, the tool-call waterfall and table,
// the claim check (verdict bar and per-claim table), and the research brief on demand.

import { totalMs } from "../src/model/waterfall";
import { el, fmtMs, fmtTime, renderVerdictBar, renderWaterfall, statePill, toolChip } from "./ui";

interface VsCodeApi {
  postMessage(msg: unknown): void;
}
declare function acquireVsCodeApi(): VsCodeApi;

type Trace = {
  rid: string;
  origin: string;
  session: string | null;
  email: string;
  started: string;
  finished: string | null;
  state: string;
  stop_reason: string | null;
  tools: { seq: number; name: string; args: string; outcome: string; ms: number; finished: string | null }[];
  approvals: { id: string | null; title: string; detail: string; record: string | null; answer: boolean | null; answered: string | null; source: string | null }[];
  review: Record<string, unknown> | null;
  verdicts: { claim: string; sentence: string; predicate: string; verdict: string; rule: string; sources: string[]; because: string }[];
  facts_count: number;
  brief?: string | null;
  source: string;
};

const vscode = acquireVsCodeApi();
const app = document.getElementById("app") as HTMLElement;

function stat(k: string, v: string): HTMLElement {
  const s = el("div", "stat");
  s.append(el("div", "v", v), el("div", "k", k));
  return s;
}

function render(t: Trace): void {
  app.replaceChildren();
  const top = el("div", "topbar");
  top.append(el("h1", "title", `trace ${t.rid.slice(0, 16)}`), statePill(t.state), el("span", "label", t.session ? `${t.origin} · ${t.session}` : t.origin), el("div", "spacer"));
  const refresh = el("button", undefined, "Refresh");
  refresh.onclick = () => vscode.postMessage({ type: "refresh" });
  top.append(refresh);
  if (!t.brief && t.facts_count > 0) {
    const brief = el("button", "primary", "Load brief");
    brief.onclick = () => vscode.postMessage({ type: "brief" });
    top.append(brief);
  }
  app.append(top);

  const page = el("div", "page");
  const started = Date.parse(t.started);
  const finished = t.finished ? Date.parse(t.finished) : NaN;
  const stats = el("div", "stats");
  stats.append(
    stat("tool calls", String(t.tools.length)),
    stat("tool time", fmtMs(totalMs(t.tools))),
    stat("wall time", Number.isFinite(started) && Number.isFinite(finished) ? fmtMs(finished - started) : "—"),
    stat("facts", String(t.facts_count)),
    stat("approvals", String(t.approvals.length)),
    stat("source", t.source),
  );
  page.append(stats);
  page.append(el("div", "label", `${t.email} · started ${fmtTime(t.started)}${t.finished ? ` · finished ${fmtTime(t.finished)}` : ""}${t.stop_reason ? ` · stop ${t.stop_reason}` : ""} · ${t.rid}`));

  if (t.approvals.length) {
    page.append(el("h2", "section", "approvals"));
    for (const a of t.approvals) {
      const card = el("div", `approval${a.answered ? " answered" : ""}`);
      card.append(el("div", "t", a.title || "Approval"));
      if (a.detail) card.append(el("pre", "code", a.detail));
      const row = el("div", "row");
      if (a.answered) row.append(el("span", "label", `${a.answer === null ? "expired" : a.answer ? "approved" : "declined"} ${fmtTime(a.answered)}${a.source ? ` via ${a.source}` : ""}`));
      else if (a.id && t.session) {
        const yes = el("button", "go", "Approve");
        yes.onclick = () => vscode.postMessage({ type: "decide", id: a.id, approve: true });
        const no = el("button", "danger", "Decline");
        no.onclick = () => vscode.postMessage({ type: "decide", id: a.id, approve: false });
        row.append(yes, no);
      } else row.append(el("span", "dim", "Decide this one in Discord."));
      if (a.record) row.append(el("span", "dim", `record ${a.record}`));
      card.append(row);
      page.append(card);
    }
  }

  page.append(el("h2", "section", `tool calls · ${fmtMs(totalMs(t.tools))}`));
  if (t.tools.length) {
    const panel = el("div", "panel");
    panel.append(renderWaterfall(t.tools));
    page.append(panel);
    const table = el("table", "grid");
    const head = el("tr");
    for (const h of ["#", "tool", "arguments", "outcome", "took", "finished"]) head.append(el("th", undefined, h));
    const thead = el("thead");
    thead.append(head);
    table.append(thead);
    const body = el("tbody");
    for (const c of [...t.tools].sort((a, b) => a.seq - b.seq)) {
      const tr = el("tr");
      const tool = el("td");
      tool.append(toolChip({ name: c.name, outcome: c.outcome }));
      tr.append(el("td", "mono dim", String(c.seq)), tool, el("td", "mono", c.args || "—"), el("td", `mono ${/error|refused|denied/.test(c.outcome) ? "v-contradicted" : c.outcome === "empty" ? "v-unsupported" : "v-proved"}`, c.outcome), el("td", "mono", fmtMs(c.ms)), el("td", "mono dim", fmtTime(c.finished)));
      body.append(tr);
    }
    table.append(body);
    page.append(table);
  } else page.append(el("p", "dim", t.source === "logs" ? "No tool_done lines for this request." : "No tool calls yet."));

  page.append(el("h2", "section", "claim check"));
  const r = (t.review ?? {}) as Record<string, number | boolean | unknown[]>;
  const bar = renderVerdictBar(r as Record<string, number>);
  if (bar) page.append(bar);
  else page.append(el("p", "dim", t.finished ? "No claim check ran for this turn." : "Not checked yet."));
  const flags = ["timed_out", "revised", "feedback"].filter((k) => r[k]);
  if (flags.length) {
    const row = el("div", "meta-row");
    for (const f of flags) row.append(el("span", "badge", f.replace("_", " ")));
    page.append(row);
  }
  if (t.verdicts.length) {
    const table = el("table", "grid");
    const head = el("tr");
    for (const h of ["claim", "verdict", "predicate", "sentence", "rule", "sources", ""]) head.append(el("th", undefined, h));
    const thead = el("thead");
    thead.append(head);
    table.append(thead);
    const body = el("tbody");
    for (const v of t.verdicts) {
      const tr = el("tr");
      tr.append(el("td", "mono dim", v.claim), el("td", `mono v-${v.verdict}`, v.verdict), el("td", "mono", v.predicate), el("td", undefined, v.sentence || v.because), el("td", "dim", v.rule), el("td", "mono dim", v.sources.join("; ")));
      const rerun = el("button", undefined, "Re-run under rules");
      rerun.title = "Open this turn's facts in the rules workbench";
      rerun.onclick = () => vscode.postMessage({ type: "rerun", rid: t.rid });
      const cell = el("td");
      cell.append(rerun);
      tr.append(cell);
      body.append(tr);
    }
    table.append(body);
    page.append(table);
  }

  if (t.brief) {
    page.append(el("h2", "section", "research brief"));
    page.append(el("pre", "code", t.brief));
  }
  app.append(page);
}

// A VS Code webview: only the extension host holds this window (CSP default-src 'none', no
// frames), and each message is read by type, never evaluated.
// nosemgrep: javascript.browser.security.insufficient-postmessage-origin-validation.insufficient-postmessage-origin-validation
window.addEventListener("message", (event: MessageEvent<{ type: string; trace?: Trace; message?: string }>) => {
  const d = event.data;
  if (d.type === "trace" && d.trace) render(d.trace);
  else if (d.type === "error") app.replaceChildren(el("div", "error-box", `Could not load the trace: ${d.message ?? "unknown error"}`));
});
vscode.postMessage({ type: "refresh" });
