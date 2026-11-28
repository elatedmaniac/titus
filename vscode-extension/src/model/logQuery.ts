import { RID, isWhen } from "../logfmt";

export interface LogFilter {
  since?: string;
  until?: string;
  rid?: string;
  logger?: string;
  level?: "DEBUG" | "INFO" | "WARNING" | "ERROR" | "CRITICAL";
  text?: string;
  limit?: number;
  direction?: "forward" | "backward";
}

export const LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] as const;
export const FILTER_KEYS = ["since", "until", "rid", "logger", "level", "text"] as const;

/** Only the parameters the API allow-lists, validated as it validates them; nothing else
 *  (never a selector or a query) can leave the extension. */
export function toParams(filter: LogFilter): URLSearchParams {
  const p = new URLSearchParams();
  if (filter.since) {
    if (!isWhen(filter.since)) throw new Error(`since: ${filter.since} is not a time`);
    p.set("since", filter.since);
  }
  if (filter.until) {
    if (!isWhen(filter.until)) throw new Error(`until: ${filter.until} is not a time`);
    p.set("until", filter.until);
  }
  if (filter.rid) {
    if (!RID.test(filter.rid)) throw new Error("rid must be 6-32 hex characters");
    p.set("rid", filter.rid);
  }
  if (filter.logger) {
    if (!/^[a-z0-9_.-]{1,64}$/.test(filter.logger)) throw new Error("logger must be a dotted name");
    p.set("logger", filter.logger);
  }
  if (filter.level) {
    if (!LEVELS.includes(filter.level)) throw new Error("level must be DEBUG…CRITICAL");
    p.set("level", filter.level);
  }
  if (filter.text) {
    if (filter.text.length > 200 || /[\p{Cc}]/u.test(filter.text)) throw new Error("text: at most 200 printable characters");
    p.set("text", filter.text);
  }
  if (filter.limit !== undefined) {
    if (!Number.isInteger(filter.limit) || filter.limit < 1 || filter.limit > 500) throw new Error("limit must be 1..500");
    p.set("limit", String(filter.limit));
  }
  if (filter.direction) p.set("direction", filter.direction);
  return p;
}

export function describe(filter: LogFilter): string {
  const parts = FILTER_KEYS.filter((k) => filter[k]).map((k) => `${k}=${filter[k]}`);
  return parts.length ? parts.join(" ") : "no filters (last " + (filter.since ?? "15m") + ")";
}
