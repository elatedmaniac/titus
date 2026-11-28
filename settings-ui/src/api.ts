// The settings page's view of the agent API (discord-bot/app/*_api.py). Cookie-authenticated
// through Cloudflare Access; every write carries the header the admission layer demands.

export interface StoredKey { name: string; created_ns: number; verified_ns: number | null; status: "stored" | "verified" | "invalid" }
export interface KeyProvider { name: string; label: string; where: string; metered: boolean; operator_fallback: boolean }
export interface KeysResponse { keys: StoredKey[]; providers: KeyProvider[] }
export interface Account { email: string; tier: string | null; owner: boolean; expires_in: number; discord: { linked: boolean; name: string | null } }
export interface PrefKind { key: string; kind: string; about: string }
export interface PrefRow { key: string; value: string | number | string[]; rendered: string; stated_at: number }
export interface PrefsResponse { prefs: PrefRow[]; keys: PrefKind[] }
export interface PendingApproval { session: string; id: string; title: string; detail: string; kind: string | null }

export class ApiError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

const WRITE_HEADERS = { "content-type": "application/json", "x-requested-with": "titus-settings" };

export async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? { accept: "application/json", "x-requested-with": "titus-settings" } : { accept: "application/json", ...WRITE_HEADERS },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  let data: Record<string, unknown> = {};
  try { data = text ? (JSON.parse(text) as Record<string, unknown>) : {}; } catch { /* non-JSON refusal */ }
  if (!r.ok) throw new ApiError(r.status, String(data["error"] ?? text.slice(0, 120) ?? `HTTP ${r.status}`));
  return data as T;
}

export const api = {
  account: () => call<Account>("GET", "/api/account"),
  keys: () => call<KeysResponse>("GET", "/api/keys"),
  setKey: (name: string, value: string) => call<{ name: string; verified: boolean; probe: string }>("POST", "/api/keys", { name, value }),
  clearKey: (name: string) => call<{ removed: number }>("DELETE", `/api/keys/${encodeURIComponent(name)}`),
  prefs: () => call<PrefsResponse>("GET", "/api/prefs"),
  setPref: (key: string, value: string) => call<PrefRow>("POST", "/api/prefs", { key, value }),
  clearPref: (key: string) => call<{ removed: number }>("DELETE", `/api/prefs/${encodeURIComponent(key)}`),
  approvals: () => call<{ approvals: PendingApproval[] }>("GET", "/api/approvals"),
  decide: (session: string, id: string, approve: boolean) => call<unknown>("POST", `/api/sessions/${encodeURIComponent(session)}/approvals/${encodeURIComponent(id)}`, { approve }),
};
