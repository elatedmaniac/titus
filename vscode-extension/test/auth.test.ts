import { describe, expect, it } from "vitest";
import { base64url, pkceChallenge, pkceVerifier } from "../src/pkce";

describe("PKCE", () => {
  it("computes the RFC 7636 S256 challenge for the reference verifier", () => {
    // RFC 7636 appendix B.
    expect(pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });
  it("encodes base64url without padding", () => {
    expect(base64url(Buffer.from([0xfb, 0xff, 0xbf]))).toBe("-_-_");
  });
  it("makes verifiers of the RFC's length and alphabet", () => {
    const v = pkceVerifier();
    expect(v).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(pkceVerifier()).not.toBe(v);
  });
});
