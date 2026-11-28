import { describe, expect, it } from "vitest";
import { RETRIES, send, UploadError } from "../src/upload";
import type { Fetch } from "../src/upload";

/** A vault in memory: keeps bytes by offset, and misbehaves on request. */
function vault(size: number, plan: { failAt?: number[]; loseReplyAt?: number[]; refuse?: number } = {}) {
  let stored = 0;
  let calls = 0;
  const log: string[] = [];
  const reply = (status: number, headers: Record<string, string> = {}, body?: unknown) =>
    new Response(body === undefined ? null : JSON.stringify(body), { status, headers });
  const fetcher: Fetch = async (_url, init) => {
    calls += 1;
    if (init.method === "HEAD") { log.push(`HEAD ${stored}`); return reply(200, { "upload-offset": String(stored) }); }
    const headers = init.headers as Record<string, string>;
    const offset = Number(headers["upload-offset"]);
    const length = (init.body as Blob).size;
    log.push(`PATCH ${offset}+${length}`);
    if (plan.refuse) return reply(plan.refuse, {}, { error: "this upload belongs to someone else" });
    if (plan.failAt?.includes(calls)) throw new TypeError("network down");
    if (offset !== stored) return reply(409, {}, { error: `offset is ${stored}` });
    stored += length;
    if (plan.loseReplyAt?.includes(calls)) throw new TypeError("reply lost");
    return reply(204, { "upload-offset": String(stored), ...(stored === size ? { "upload-sha256": "f".repeat(64) } : {}) });
  };
  return { fetcher, log, stored: () => stored };
}

const file = new Blob([new Uint8Array(2500)]);
const target = { url: "/uploads/abc", chunk: 1000, size: 2500 };
const wait = async () => {};

describe("sending a file to the vault", () => {
  it("sends it in chunks from the vault's offset and returns the sha256", async () => {
    const v = vault(2500);
    const seen: number[] = [];
    const sha = await send(file, target, (p) => seen.push(p.sent), { fetcher: v.fetcher, wait });
    expect(sha).toBe("f".repeat(64));
    expect(v.log).toEqual(["HEAD 0", "PATCH 0+1000", "PATCH 1000+1000", "PATCH 2000+500"]);
    expect(seen).toEqual([0, 1000, 2000, 2500]);
  });
  it("sends a chunk again after the network drops", async () => {
    const v = vault(2500, { failAt: [3] });
    await send(file, target, () => {}, { fetcher: v.fetcher, wait });
    expect(v.log).toEqual(["HEAD 0", "PATCH 0+1000", "PATCH 1000+1000", "HEAD 1000", "PATCH 1000+1000", "PATCH 2000+500"]);
    expect(v.stored()).toBe(2500);
  });
  it("does not send a chunk twice when only its reply was lost", async () => {
    const v = vault(2500, { loseReplyAt: [2] });
    await send(file, target, () => {}, { fetcher: v.fetcher, wait });
    expect(v.log).toEqual(["HEAD 0", "PATCH 0+1000", "HEAD 1000", "PATCH 1000+1000", "PATCH 2000+500"]);
    expect(v.stored()).toBe(2500);
  });
  it("resumes a half-sent file where the vault has it", async () => {
    const v = vault(2500);
    await send(file.slice(0, 2500), target, () => {}, { fetcher: v.fetcher, wait, stop: (() => { let n = 0; return () => n++ >= 1; })() }).catch((e) => expect((e as UploadError).message).toBe("paused"));
    expect(v.stored()).toBe(1000);
    await send(file, target, () => {}, { fetcher: v.fetcher, wait });
    expect(v.log.slice(-3)).toEqual(["HEAD 1000", "PATCH 1000+1000", "PATCH 2000+500"]);
  });
  it("stops at once on a refusal that sending again cannot fix", async () => {
    const v = vault(2500, { refuse: 403 });
    await expect(send(file, target, () => {}, { fetcher: v.fetcher, wait })).rejects.toMatchObject({ status: 403, message: "this upload belongs to someone else" });
    expect(v.log).toEqual(["HEAD 0", "PATCH 0+1000"]);
  });
  it("gives up after repeated failures", async () => {
    const v = vault(2500, { failAt: Array.from({ length: 40 }, (_, i) => i + 1).filter((n) => n % 2 === 0) });
    await expect(send(file, target, () => {}, { fetcher: v.fetcher, wait })).rejects.toBeInstanceOf(UploadError);
    expect(v.log.filter((l) => l.startsWith("PATCH")).length).toBe(RETRIES + 1);
  });
});
