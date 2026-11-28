// Sending one file to the vault in chunks (docs/file-vault.md). The vault keeps the offset:
// every chunk says where it starts, a refused offset is answered by asking where the upload
// really is, and a failed chunk is sent again. Nothing is held in memory but one chunk.

export interface UploadTarget { url: string; chunk: number; size: number }
export interface Progress { sent: number; size: number }
export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export class UploadError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

const HEADERS = { "x-requested-with": "titus-settings" };
export const RETRIES = 5;

async function reason(r: Response): Promise<string> {
  try { return String(((await r.json()) as { error?: unknown }).error ?? `HTTP ${r.status}`); } catch { return `HTTP ${r.status}`; }
}

/** Where the vault says the upload is. */
export async function offsetOf(target: UploadTarget, fetcher: Fetch): Promise<number> {
  const r = await fetcher(target.url, { method: "HEAD", credentials: "same-origin", headers: HEADERS });
  if (!r.ok) throw new UploadError(r.status, r.status === 404 ? "the upload is gone; start it again" : `HTTP ${r.status}`);
  const offset = Number(r.headers.get("upload-offset"));
  if (!Number.isInteger(offset) || offset < 0) throw new UploadError(502, "the vault did not report an offset");
  return offset;
}

/**
 * Send `file` from the vault's current offset to the end. Resolves with the sha256 the vault
 * computed. `stop()` returning true ends it between chunks (the upload stays resumable).
 */
export async function send(
  file: Blob, target: UploadTarget, onProgress: (p: Progress) => void,
  opts: { fetcher?: Fetch; stop?: () => boolean; wait?: (ms: number) => Promise<void> } = {},
): Promise<string> {
  const fetcher = opts.fetcher ?? ((url, init) => fetch(url, init));
  const wait = opts.wait ?? ((ms) => new Promise<void>((r) => setTimeout(r, ms)));
  let offset = await offsetOf(target, fetcher);
  let failures = 0;
  onProgress({ sent: offset, size: target.size });
  for (;;) {
    if (opts.stop?.()) throw new UploadError(0, "paused");
    const end = Math.min(offset + target.chunk, target.size);
    let r: Response | null = null;
    try {
      r = await fetcher(target.url, {
        method: "PATCH", credentials: "same-origin",
        headers: { ...HEADERS, "content-type": "application/offset+octet-stream", "upload-offset": String(offset) },
        body: file.slice(offset, end),
      });
    } catch { r = null; } // the network dropped: the vault kept nothing of this chunk
    if (r && r.status === 204) {
      failures = 0;
      offset = Number(r.headers.get("upload-offset"));
      onProgress({ sent: offset, size: target.size });
      const sha = r.headers.get("upload-sha256");
      if (sha) return sha;
      if (offset >= target.size) throw new UploadError(502, "the vault did not confirm the file");
      continue;
    }
    // A refusal that sending again cannot fix ends the upload with the vault's words.
    if (r && [400, 401, 403, 404, 413, 415].includes(r.status)) throw new UploadError(r.status, await reason(r));
    failures += 1;
    if (failures > RETRIES) throw new UploadError(r?.status ?? 0, r ? await reason(r) : "the connection kept failing");
    await wait(Math.min(30_000, 1000 * 2 ** (failures - 1)));
    // 409 means our offset is wrong (a chunk landed but its reply was lost): ask, then go on.
    offset = await offsetOf(target, fetcher);
    onProgress({ sent: offset, size: target.size });
  }
}
