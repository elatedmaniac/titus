import type { Review, ToolCall } from "../types";

// A session's conversation as this machine saw it. The API keeps only the last answer, so
// the extension keeps the turns it sent and received (and imports a finished turn that came
// from elsewhere, MCP or Discord, when it opens a session).

export interface Message {
  role: "user" | "agent" | "system";
  text: string;
  at: string;
  rid?: string;
  state?: string;
  stopReason?: string | null;
  tools?: ToolCall[];
  review?: Review | null;
}

export const TRANSCRIPT_MAX = 120;

export function append(list: Message[], msg: Message, max = TRANSCRIPT_MAX): Message[] {
  // An agent answer for a request already on file replaces it (a trace that arrived later).
  if (msg.role === "agent" && msg.rid) {
    const i = list.findIndex((m) => m.role === "agent" && m.rid === msg.rid);
    if (i >= 0) {
      const next = [...list];
      next[i] = { ...list[i], ...msg };
      return next.slice(-max);
    }
  }
  return [...list, msg].slice(-max);
}

export function hasAnswer(list: Message[], rid: string): boolean {
  return list.some((m) => m.role === "agent" && m.rid === rid);
}

/** The claim-check footer the bot appends (`-# 🔎 checked: 4 proved …`), as counts. */
export function checkedCounts(text: string): Record<string, number> {
  const line = text.split("\n").find((l) => /^-#\s*🔎/.test(l));
  const out: Record<string, number> = {};
  if (!line) return out;
  for (const m of line.matchAll(/(\d+)\s+(proved|contradicted|unsupported|stale|not established|mistranslated)/g)) {
    const key = m[2] === "not established" ? "unsupported" : (m[2] as string);
    out[key] = (out[key] ?? 0) + Number(m[1]);
  }
  return out;
}
