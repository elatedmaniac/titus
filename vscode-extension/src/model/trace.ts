import type { Trace, TraceSummary } from "../types";

export interface TimelineRow {
  seq: number;
  name: string;
  args: string;
  outcome: string;
  ms: string;
  finished: string;
  slow: boolean;
}

export function timeline(trace: Trace): TimelineRow[] {
  return [...trace.tools]
    .sort((a, b) => a.seq - b.seq)
    .map((t) => ({
      seq: t.seq,
      name: t.name,
      args: t.args,
      outcome: t.outcome,
      ms: formatMs(t.ms),
      finished: t.finished ? t.finished.replace("T", " ").slice(0, 19) : "",
      slow: t.ms >= 10_000,
    }));
}

export function formatMs(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1000)}s`;
}

export function pendingApprovals(trace: Trace): Trace["approvals"] {
  return trace.approvals.filter((a) => a.answered === null && a.id !== null);
}

export function reviewLine(trace: Trace): string {
  const r = trace.review;
  if (!r) return trace.finished ? "no claim check" : "not checked yet";
  const bits = [
    `${r.proved ?? 0} proved`,
    `${r.contradicted ?? 0} contradicted`,
    `${r.unsupported ?? 0} unsupported`,
  ];
  if (r.stale) bits.push(`${r.stale} stale`);
  if (r.mistranslated) bits.push(`${r.mistranslated} mistranslated`);
  if (r.timed_out) bits.push("timed out");
  if (r.revised) bits.push("revised");
  if (r.feedback) bits.push("re-researched");
  return bits.join(" · ");
}

export function isBusy(state: string): boolean {
  return state === "running" || state === "awaiting_approval";
}

export function summaryLabel(t: TraceSummary): string {
  const when = t.started.replace("T", " ").slice(5, 16);
  const who = t.session ? `${t.origin}:${t.session}` : t.origin;
  return `${t.rid.slice(0, 8)} · ${when} · ${who} · ${t.state} · ${t.tool_count} tool${t.tool_count === 1 ? "" : "s"}`;
}
