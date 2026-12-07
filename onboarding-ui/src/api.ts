// The onboarding page's two calls. Same origin, authenticated by the invitation cookie nginx
// already checked; the page itself never sees or stores a token.

export interface Session {
  /** unlinked: the invitation was used and the link it made has since been removed. */
  state: "invited" | "linked" | "unlinked";
  /** "reader" | "operator" | "admin" today; an unknown tier is shown as sent. */
  tier: string;
  discord_tag: string | null;
  email: string | null;
  /** Unix seconds. */
  expires_at: number;
  google_data_url: string | null;
  /** Where a linked person removes the link, and the tickets page: sent only while linked. */
  unlink_url: string | null;
  tickets_url: string | null;
}
export interface LinkReply { url: string; expires_at: number }

/** Why a call failed, as the page needs to tell the person:
 *  ended = the invitation is over; busy = wait a few minutes; unavailable = try again now;
 *  network = the request never got an answer. */
export type Failure = "ended" | "busy" | "unavailable" | "network";

export class ApiError extends Error {
  constructor(readonly failure: Failure, readonly status: number | null, message: string) { super(message); }
}

export function failureOf(e: unknown): Failure {
  return e instanceof ApiError ? e.failure : "network";
}

const MARK = { accept: "application/json", "x-requested-with": "titus-onboarding" };

function failureFor(status: number): Failure {
  if (status === 401 || status === 410) return "ended";
  if (status === 409) return "busy";
  return "unavailable";
}

function isHttps(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try { return new URL(value).protocol === "https:"; } catch { return false; }
}

async function call(method: "GET" | "POST", path: string, body?: unknown): Promise<Record<string, unknown>> {
  let r: Response;
  let text: string;
  try {
    r = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body === undefined ? MARK : { ...MARK, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    text = await r.text();
  } catch (e) {
    throw new ApiError("network", null, e instanceof Error ? e.message : "request failed");
  }
  let data: unknown = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* a non-JSON refusal, e.g. a proxy's error page */ }
  const fields = typeof data === "object" && data !== null && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  if (!r.ok) {
    const detail = fields !== null && typeof fields["detail"] === "string" ? fields["detail"] : `HTTP ${r.status}`;
    throw new ApiError(failureFor(r.status), r.status, detail);
  }
  if (fields === null) throw new ApiError("unavailable", r.status, "the reply was not a JSON object");
  return fields;
}

const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

export async function getSession(): Promise<Session> {
  const d = await call("GET", "/api/onboarding/session");
  const state = d["state"];
  const tier = d["tier"];
  const expires = d["expires_at"];
  if ((state !== "invited" && state !== "linked" && state !== "unlinked") || typeof tier !== "string" || typeof expires !== "number" || !Number.isFinite(expires)) {
    throw new ApiError("unavailable", 200, "the reply was not a session");
  }
  // Rendered as links, so only ever https addresses.
  const link = (name: string): string | null => { const v = d[name]; return isHttps(v) ? v : null; };
  return {
    state,
    tier,
    discord_tag: text(d["discord_tag"]),
    email: text(d["email"]),
    expires_at: expires,
    google_data_url: link("google_data_url"),
    unlink_url: link("unlink_url"),
    tickets_url: link("tickets_url"),
  };
}

export async function requestLink(): Promise<LinkReply> {
  const d = await call("POST", "/api/onboarding/link", {});
  const url = d["url"];
  const expires = d["expires_at"];
  // The browser is sent to this address, so it must be an absolute https one.
  if (!isHttps(url)) throw new ApiError("unavailable", 200, "the reply held no sign-in link");
  return { url, expires_at: typeof expires === "number" ? expires : 0 };
}
