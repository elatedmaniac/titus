import { describe, expect, it, vi } from "vitest";
import manifest from "../package.json";
import { AgentApi } from "../src/api";
import { AccessAuth } from "../src/auth";
import { BaseUrlNotSet, NotSignedIn, ensureBaseUrl, normalizeBaseUrl, requireBaseUrl, validateBaseUrl } from "../src/baseUrl";

// api.ts and auth.ts import `vscode`, which exists only inside the editor; the parts under
// test use nothing of it but an event emitter. (vi.mock is hoisted above the imports.)
vi.mock("vscode", () => ({
  EventEmitter: class {
    readonly fired: unknown[] = [];
    event = () => ({ dispose: () => undefined });
    fire(e: unknown) {
      this.fired.push(e);
    }
  },
}));

describe("the base URL setting", () => {
  it("has no default host in the manifest", () => {
    expect(manifest.contributes.configuration.properties["titusAgent.baseUrl"].default).toBe("");
  });
  it("normalizes: trims, drops trailing slashes, and reads anything else as unset", () => {
    expect(normalizeBaseUrl(" https://agent.example.com// ")).toBe("https://agent.example.com");
    expect(normalizeBaseUrl("")).toBe("");
    expect(normalizeBaseUrl("   ")).toBe("");
    expect(normalizeBaseUrl(undefined)).toBe("");
    expect(normalizeBaseUrl(null)).toBe("");
    expect(normalizeBaseUrl(42)).toBe("");
  });
  it("requireBaseUrl throws BaseUrlNotSet, which handlers of NotSignedIn also catch", () => {
    expect(requireBaseUrl("https://agent.example.com/")).toBe("https://agent.example.com");
    expect(() => requireBaseUrl("")).toThrow(BaseUrlNotSet);
    expect(() => requireBaseUrl(undefined)).toThrow(NotSignedIn);
  });
  it("validates an https URL without credentials, query or fragment", () => {
    expect(validateBaseUrl("https://agent.example.com")).toBeNull();
    expect(validateBaseUrl(" https://agent.example.com/base/ ")).toBeNull();
    for (const bad of ["", "agent.example.com", "http://agent.example.com", "ftp://agent.example.com", "https://user:pw@agent.example.com", "https://agent.example.com/?a=1", "https://agent.example.com/#x", "javascript:alert(1)"]) {
      expect(validateBaseUrl(bad), bad).toEqual(expect.any(String));
    }
  });
});

describe("ensureBaseUrl", () => {
  it("returns the set value without asking", async () => {
    const ask = vi.fn();
    const save = vi.fn();
    expect(await ensureBaseUrl({ current: () => "https://agent.example.com/", ask, save })).toBe("https://agent.example.com");
    expect(ask).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
  });
  it("asks when unset and saves the normalized answer", async () => {
    const save = vi.fn(async () => undefined);
    expect(await ensureBaseUrl({ current: () => "", ask: async () => " https://agent.example.com/ ", save })).toBe("https://agent.example.com");
    expect(save).toHaveBeenCalledExactlyOnceWith("https://agent.example.com");
  });
  it("throws BaseUrlNotSet and saves nothing when the question is dismissed or the answer is not https", async () => {
    const save = vi.fn();
    await expect(ensureBaseUrl({ current: () => undefined, ask: async () => undefined, save })).rejects.toBeInstanceOf(BaseUrlNotSet);
    await expect(ensureBaseUrl({ current: () => "", ask: async () => "http://agent.example.com", save })).rejects.toBeInstanceOf(BaseUrlNotSet);
    expect(save).not.toHaveBeenCalled();
  });
});

describe("with no base URL set", () => {
  const secrets = { get: vi.fn(async () => JSON.stringify({ access_token: "t", expires_at: 9e9 })), store: vi.fn(), delete: vi.fn() };
  const ctx = { secrets, globalState: { get: vi.fn(), update: vi.fn() } };
  const out = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

  it("the sign-in and every API call stop with BaseUrlNotSet before any request or secret read", async () => {
    const fetched = vi.fn();
    const auth = new AccessAuth(ctx as never, () => "", fetched as never);
    const api = new AgentApi(auth, () => "", out as never, fetched as never);
    expect(await auth.isSignedIn()).toBe(false);
    await expect(auth.getToken()).rejects.toBeInstanceOf(BaseUrlNotSet);
    await expect(auth.signIn()).rejects.toBeInstanceOf(BaseUrlNotSet);
    await expect(api.identity()).rejects.toBeInstanceOf(BaseUrlNotSet);
    await expect(api.sessions()).rejects.toBeInstanceOf(BaseUrlNotSet);
    expect(fetched).not.toHaveBeenCalled();
    expect(secrets.get).not.toHaveBeenCalled();
  });

  it("a token held in memory is dropped when the base URL changes", async () => {
    let base = "https://agent.example.com";
    const auth = new AccessAuth(ctx as never, () => base, vi.fn() as never);
    expect(await auth.getToken()).toBe("t");
    expect(secrets.get).toHaveBeenLastCalledWith("titusAgent.tokens:https://agent.example.com");
    base = "";
    await auth.baseUrlChanged();
    expect(await auth.isSignedIn()).toBe(false);
    await expect(auth.getToken()).rejects.toBeInstanceOf(BaseUrlNotSet);
  });
});
