// Sign-in is the agent host's own OAuth 2.1 (Cloudflare Access): discovery from the
// protected-resource metadata, dynamic client registration once, PKCE, a loopback
// redirect, and a bearer token the host turns into the same verified identity nginx and
// the bot already check. The extension holds nothing else: no service tokens, nothing from
// the repository's secrets. The only credential lives in VS Code's SecretStorage.

import * as http from "node:http";
import * as vscode from "vscode";
import { NotSignedIn, normalizeBaseUrl, requireBaseUrl } from "./baseUrl";
import { pkceChallenge, pkceVerifier, randomState } from "./pkce";

// See api.ts: Cloudflare challenges generic HTTP-library agents.
const USER_AGENT = "titus-agent-vscode/0.2.0 (VS Code)";

export { NotSignedIn };

interface Tokens {
  access_token: string;
  refresh_token?: string;
  expires_at: number; // epoch seconds
}

interface Metadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  code_challenge_methods_supported?: string[];
  scopes_supported?: string[];
}

export interface AuthState {
  signedIn: boolean;
}

// The Access application's dynamic-client-registration allow-list names this exact URI
// (`http://127.0.0.1:8766/callback`, added 2026-11-02 beside the MCP client's 8765); any
// other redirect is refused at registration, so changing the port means changing the
// allow-list on the Cloudflare side first.
const REDIRECT_PORT = 8766;
const REDIRECT_URI = `http://127.0.0.1:${REDIRECT_PORT}/callback`;
const LOGIN_TIMEOUT_MS = 5 * 60 * 1000;

export type Fetch = typeof fetch;

export class AccessAuth {
  private readonly changed = new vscode.EventEmitter<AuthState>();
  readonly onDidChange = this.changed.event;
  private cached: Tokens | null = null;

  constructor(
    private readonly ctx: vscode.ExtensionContext,
    private readonly baseUrl: () => string,
    private readonly fetchImpl: Fetch = fetch,
  ) {}

  private key(kind: "tokens" | "client"): string {
    // A registered client is bound to its redirect URI, so a port change re-registers.
    return kind === "client" ? `titusAgent.client:${this.baseUrl()}:${REDIRECT_URI}` : `titusAgent.tokens:${this.baseUrl()}`;
  }

  async isSignedIn(): Promise<boolean> {
    return (await this.load()) !== null;
  }

  private async load(): Promise<Tokens | null> {
    // Without a host there is no sign-in to find (and no key to look one up under).
    if (!normalizeBaseUrl(this.baseUrl())) return null;
    if (this.cached) return this.cached;
    const raw = await this.ctx.secrets.get(this.key("tokens"));
    if (!raw) return null;
    try {
      this.cached = JSON.parse(raw) as Tokens;
    } catch {
      this.cached = null;
    }
    return this.cached;
  }

  private async save(tokens: Tokens | null): Promise<void> {
    this.cached = tokens;
    if (tokens) await this.ctx.secrets.store(this.key("tokens"), JSON.stringify(tokens));
    else await this.ctx.secrets.delete(this.key("tokens"));
    this.changed.fire({ signedIn: tokens !== null });
  }

  /** A bearer token, refreshed when within a minute of expiry. */
  async getToken(): Promise<string> {
    requireBaseUrl(this.baseUrl());
    const tokens = await this.load();
    if (!tokens) throw new NotSignedIn();
    if (tokens.expires_at - 60 > Date.now() / 1000) return tokens.access_token;
    if (!tokens.refresh_token) {
      await this.save(null);
      throw new NotSignedIn();
    }
    const meta = await this.metadata();
    const client = await this.client(meta);
    try {
      const fresh = await this.tokenRequest(meta, {
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: client.client_id,
        resource: this.baseUrl(),
      });
      await this.save(fresh);
      return fresh.access_token;
    } catch {
      await this.save(null);
      throw new NotSignedIn();
    }
  }

  /** The server said the token is no good: forget it once; the caller re-prompts. */
  async invalidate(): Promise<void> {
    await this.save(null);
  }

  /** The base URL changed: a token held in memory belongs to the previous host. */
  async baseUrlChanged(): Promise<void> {
    this.cached = null;
    this.changed.fire({ signedIn: await this.isSignedIn() });
  }

  async signOut(): Promise<void> {
    await this.save(null);
  }

  async signIn(): Promise<void> {
    const meta = await this.metadata();
    if (!(meta.code_challenge_methods_supported ?? ["S256"]).includes("S256")) {
      throw new Error("The sign-in server does not support PKCE S256");
    }
    const client = await this.client(meta);
    const verifier = pkceVerifier();
    const challenge = pkceChallenge(verifier);
    const state = randomState();
    const code = await this.loopback(state, () => {
      const url = new URL(meta.authorization_endpoint);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", client.client_id);
      url.searchParams.set("redirect_uri", REDIRECT_URI);
      url.searchParams.set("code_challenge", challenge);
      url.searchParams.set("code_challenge_method", "S256");
      url.searchParams.set("state", state);
      url.searchParams.set("resource", this.baseUrl());
      if (meta.scopes_supported?.length) url.searchParams.set("scope", meta.scopes_supported.join(" "));
      return vscode.env.openExternal(vscode.Uri.parse(url.toString()));
    });
    const tokens = await this.tokenRequest(meta, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: client.client_id,
      code_verifier: verifier,
      resource: this.baseUrl(),
    });
    await this.save(tokens);
  }

  // ── discovery, registration, tokens ───────────────────────────────────────

  private async metadata(): Promise<Metadata> {
    const base = requireBaseUrl(this.baseUrl());
    const prm = await this.json<{ authorization_servers?: string[]; resource?: string }>(
      `${base}/.well-known/oauth-protected-resource`,
    );
    const issuer = prm.authorization_servers?.[0];
    if (!issuer) throw new Error("The host publishes no authorization server");
    const meta = await this.json<Metadata>(`${issuer.replace(/\/+$/, "")}/.well-known/oauth-authorization-server`);
    if (!meta.authorization_endpoint || !meta.token_endpoint) throw new Error("Incomplete sign-in metadata");
    return meta;
  }

  private async client(meta: Metadata): Promise<{ client_id: string }> {
    const stored = this.ctx.globalState.get<{ client_id: string; issuer: string }>(this.key("client"));
    if (stored && stored.issuer === meta.issuer) return stored;
    if (!meta.registration_endpoint) throw new Error("The sign-in server does not register clients");
    const registered = await this.json<{ client_id: string }>(meta.registration_endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Titus Agent (VS Code)",
        redirect_uris: [REDIRECT_URI],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      }),
    });
    if (!registered.client_id) throw new Error("Client registration returned no client_id");
    const record = { client_id: registered.client_id, issuer: meta.issuer };
    await this.ctx.globalState.update(this.key("client"), record);
    return record;
  }

  private async tokenRequest(meta: Metadata, form: Record<string, string>): Promise<Tokens> {
    const body = new URLSearchParams(form);
    const r = await this.fetchImpl(meta.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", "user-agent": USER_AGENT },
      body,
      signal: AbortSignal.timeout(30_000),
    });
    if (!r.ok) throw new Error(`Token request failed (${r.status})`);
    const data = (await r.json()) as { access_token?: string; refresh_token?: string; expires_in?: number };
    if (!data.access_token) throw new Error("No access token in the response");
    return {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      expires_at: Math.floor(Date.now() / 1000) + (data.expires_in ?? 3600),
    };
  }

  private async json<T>(url: string, init?: RequestInit): Promise<T> {
    const headers = { ...(init?.headers as Record<string, string> | undefined), "user-agent": USER_AGENT };
    const r = await this.fetchImpl(url, { ...init, headers, signal: AbortSignal.timeout(20_000) });
    if (!r.ok) throw new Error(`${url} → ${r.status}`);
    return (await r.json()) as T;
  }

  /** Listen once on the loopback redirect, open the browser, and return the code. */
  private loopback(state: string, open: () => Thenable<boolean>): Promise<string> {
    return new Promise<string>((resolve, reject) => {
      const server = http.createServer((req, res) => {
        const url = new URL(req.url ?? "/", `http://127.0.0.1:${REDIRECT_PORT}`);
        if (url.pathname !== "/callback") {
          res.writeHead(404).end();
          return;
        }
        const got = url.searchParams;
        const page = (text: string) =>
          // Every caller passes fixed text, or the provider's error through escapeHtml.
          // nosemgrep: javascript.lang.security.html-in-template-string.html-in-template-string
          `<!doctype html><meta charset="utf-8"><title>Titus Agent</title><p style="font:16px system-ui">${text}</p>`;
        if (got.get("state") !== state) {
          res.writeHead(400, { "content-type": "text/html" }).end(page("Sign-in state mismatch; close this tab and try again."));
          return;
        }
        const code = got.get("code");
        if (!code) {
          res.writeHead(400, { "content-type": "text/html" }).end(page(`Sign-in failed: ${escapeHtml(got.get("error_description") ?? got.get("error") ?? "no code")}`));
          finish(() => reject(new Error(got.get("error") ?? "no code")));
          return;
        }
        res.writeHead(200, { "content-type": "text/html" }).end(page("Signed in to the Titus agent. You can close this tab."));
        finish(() => resolve(code));
      });
      const timer = setTimeout(() => finish(() => reject(new Error("Sign-in timed out"))), LOGIN_TIMEOUT_MS);
      const finish = (done: () => void) => {
        clearTimeout(timer);
        server.close();
        done();
      };
      server.once("error", (err: NodeJS.ErrnoException) => {
        clearTimeout(timer);
        reject(err.code === "EADDRINUSE" ? new Error(`Port ${REDIRECT_PORT} is in use; close whatever holds it and sign in again`) : err);
      });
      server.listen(REDIRECT_PORT, "127.0.0.1", () => {
        open().then(
          (opened) => {
            if (!opened) finish(() => reject(new Error("The browser did not open")));
          },
          (err) => finish(() => reject(err)),
        );
      });
    });
  }
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);
}
