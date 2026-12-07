import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, failureOf, getSession, requestLink } from "../src/api";

const session = {
  state: "invited", tier: "operator", discord_tag: "Sam (@sam)", email: null,
  expires_at: 1_800_000_000, google_data_url: null, unlink_url: null, tickets_url: null,
};

function reply(status: number, body: unknown): Response {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
}
function stub(...replies: (Response | Error)[]) {
  const f = vi.fn(async (_path: string, _init?: RequestInit) => {
    const next = replies.shift();
    if (next === undefined) throw new Error("no reply stubbed");
    if (next instanceof Error) throw next;
    return next;
  });
  vi.stubGlobal("fetch", f);
  return f;
}
async function failure(p: Promise<unknown>): Promise<string> {
  try { await p; } catch (e) {
    expect(e).toBeInstanceOf(ApiError);
    return failureOf(e);
  }
  throw new Error("expected the call to fail");
}

afterEach(() => vi.unstubAllGlobals());

describe("GET /api/onboarding/session", () => {
  it("sends the method, path, header and credentials the server expects", async () => {
    const f = stub(reply(200, session));
    expect(await getSession()).toEqual(session);
    expect(f).toHaveBeenCalledTimes(1);
    const [path, init] = f.mock.calls[0]!;
    expect(path).toBe("/api/onboarding/session");
    expect(init?.method).toBe("GET");
    expect(init?.credentials).toBe("same-origin");
    expect(init?.body).toBeUndefined();
    const headers = new Headers(init?.headers);
    expect(headers.get("x-requested-with")).toBe("titus-onboarding");
    expect(headers.has("content-type")).toBe(false);
  });

  it("maps 401 to an ended invitation", async () => {
    stub(reply(401, { detail: "invitation expired" }));
    expect(await failure(getSession())).toBe("ended");
  });
  it("maps 410 to an ended invitation", async () => {
    stub(reply(410, { detail: "gone" }));
    expect(await failure(getSession())).toBe("ended");
  });
  it("maps other statuses to unavailable", async () => {
    stub(reply(503, "upstream down"), reply(500, {}), reply(502, "<html>bad gateway</html>"));
    expect(await failure(getSession())).toBe("unavailable");
    expect(await failure(getSession())).toBe("unavailable");
    expect(await failure(getSession())).toBe("unavailable");
  });
  it("maps a fetch that throws to a network failure", async () => {
    stub(new TypeError("Failed to fetch"));
    expect(await failure(getSession())).toBe("network");
  });
  it("refuses a 200 that is not a session", async () => {
    stub(reply(200, "<html>sign in</html>"), reply(200, { state: "pending" }), reply(200, { ...session, expires_at: "soon" }));
    expect(await failure(getSession())).toBe("unavailable");
    expect(await failure(getSession())).toBe("unavailable");
    expect(await failure(getSession())).toBe("unavailable");
  });
  it("keeps only an https google_data_url", async () => {
    stub(reply(200, { ...session, google_data_url: "https://data.example.com/c" }), reply(200, { ...session, google_data_url: "javascript:alert(1)" }));
    expect((await getSession()).google_data_url).toBe("https://data.example.com/c");
    expect((await getSession()).google_data_url).toBeNull();
  });
  it("accepts the unlinked state and keeps only https unlink and tickets addresses", async () => {
    stub(reply(200, { ...session, state: "unlinked", unlink_url: "https://link.example.com/unlink", tickets_url: "http://agent.example.com/tickets/" }));
    const s = await getSession();
    expect(s.state).toBe("unlinked");
    expect(s.unlink_url).toBe("https://link.example.com/unlink");
    expect(s.tickets_url).toBeNull();
  });
  it("carries the status and the server's detail on the error", async () => {
    stub(reply(401, { detail: "invitation revoked" }));
    const e = await getSession().catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect((e as ApiError).status).toBe(401);
    expect((e as ApiError).message).toBe("invitation revoked");
  });
});

describe("POST /api/onboarding/link", () => {
  it("sends the method, path, headers, credentials and an empty JSON body", async () => {
    const f = stub(reply(200, { url: "https://team.example.com/start?x=1", expires_at: 1_800_000_000 }));
    expect(await requestLink()).toEqual({ url: "https://team.example.com/start?x=1", expires_at: 1_800_000_000 });
    const [path, init] = f.mock.calls[0]!;
    expect(path).toBe("/api/onboarding/link");
    expect(init?.method).toBe("POST");
    expect(init?.credentials).toBe("same-origin");
    expect(init?.body).toBe("{}");
    const headers = new Headers(init?.headers);
    expect(headers.get("x-requested-with")).toBe("titus-onboarding");
    expect(headers.get("content-type")).toBe("application/json");
  });

  for (const [status, expected] of [[409, "busy"], [410, "ended"], [401, "ended"], [503, "unavailable"], [500, "unavailable"], [429, "unavailable"]] as const) {
    it(`maps ${status} to ${expected}`, async () => {
      stub(reply(status, { detail: "no" }));
      expect(await failure(requestLink())).toBe(expected);
    });
  }
  it("maps a fetch that throws to a network failure", async () => {
    stub(new TypeError("Failed to fetch"));
    expect(await failure(requestLink())).toBe("network");
  });
  it("refuses a link that is not an absolute https URL", async () => {
    stub(reply(200, { url: "javascript:alert(1)", expires_at: 1 }), reply(200, { url: "http://team.example.com/", expires_at: 1 }), reply(200, { url: "/relative", expires_at: 1 }), reply(200, {}));
    for (let i = 0; i < 4; i++) expect(await failure(requestLink())).toBe("unavailable");
  });
});

describe("failureOf", () => {
  it("treats anything that is not an ApiError as a network failure", () => {
    expect(failureOf(new Error("boom"))).toBe("network");
    expect(failureOf(new ApiError("busy", 409, "x"))).toBe("busy");
  });
});
