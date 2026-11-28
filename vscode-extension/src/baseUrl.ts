// The agent's base URL has no default: the extension talks to whichever host the person
// names in `titusAgent.baseUrl` and to nothing until they do. Pure (no `vscode` import), so
// the tests drive it directly.

export class NotSignedIn extends Error {
  constructor(message = "Not signed in to the Titus agent") {
    super(message);
  }
}

/** No base URL is set. A kind of "not signed in": nothing can be, without a host. */
export class BaseUrlNotSet extends NotSignedIn {
  constructor() {
    super("The Titus agent's base URL is not set");
  }
}

/** The setting's value without surrounding space or trailing slashes; "" when unset. */
export function normalizeBaseUrl(raw: unknown): string {
  return typeof raw === "string" ? raw.trim().replace(/\/+$/, "") : "";
}

export function requireBaseUrl(raw: unknown): string {
  const url = normalizeBaseUrl(raw);
  if (!url) throw new BaseUrlNotSet();
  return url;
}

/** An input box's validator: null when `input` is an https origin (a path is allowed). */
export function validateBaseUrl(input: string): string | null {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    return "Enter a URL such as https://agent.example.com";
  }
  if (url.protocol !== "https:") return "The URL must start with https://";
  if (url.username || url.password) return "The URL must not carry a user name or password";
  if (url.search || url.hash) return "The URL must not carry a query or a fragment";
  return null;
}

export interface BaseUrlPrompt {
  current(): unknown;
  /** Asks the person; undefined when they dismiss it. */
  ask(): PromiseLike<string | undefined>;
  save(url: string): PromiseLike<void>;
}

/** The base URL, asking for it and saving the answer when none is set. */
export async function ensureBaseUrl(deps: BaseUrlPrompt): Promise<string> {
  const set = normalizeBaseUrl(deps.current());
  if (set) return set;
  const answer = await deps.ask();
  if (answer === undefined || validateBaseUrl(answer) !== null) throw new BaseUrlNotSet();
  const url = normalizeBaseUrl(answer);
  await deps.save(url);
  return url;
}
