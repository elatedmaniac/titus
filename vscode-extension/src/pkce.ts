// PKCE and encoding helpers (RFC 7636), kept free of the `vscode` module so they are unit-testable.
import * as crypto from "node:crypto";

export function base64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function pkceVerifier(): string {
  return base64url(crypto.randomBytes(32));
}

export function pkceChallenge(verifier: string): string {
  return base64url(crypto.createHash("sha256").update(verifier).digest());
}

export function randomState(): string {
  return base64url(crypto.randomBytes(16));
}
