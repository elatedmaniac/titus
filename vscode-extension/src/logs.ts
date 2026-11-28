import * as vscode from "vscode";
import type { AgentApi } from "./api";
import { ApiError } from "./api";
import { NotSignedIn } from "./auth";
import type { LogFilter } from "./model/logQuery";
import { describe } from "./model/logQuery";
import type { LogLine } from "./types";

/** The "Titus Agent Logs" output channel: fetches on demand, tails on request. */
export class Logs {
  readonly channel: vscode.LogOutputChannel;
  readonly filter: LogFilter = {};
  private readonly changed = new vscode.EventEmitter<void>();
  readonly onDidChange = this.changed.event;
  private tailing: NodeJS.Timeout | null = null;
  private seen = new Set<string>();
  private lastTs: string | null = null;
  private recentRids: string[] = [];

  constructor(
    private readonly api: AgentApi,
    private readonly config: () => { window: string; tailSeconds: number },
  ) {
    this.channel = vscode.window.createOutputChannel("Titus Agent Logs", { log: true });
  }

  get isTailing(): boolean {
    return this.tailing !== null;
  }

  rids(): string[] {
    return [...this.recentRids];
  }

  set(key: keyof LogFilter, value: string | undefined): void {
    if (value === undefined || value === "") delete this.filter[key];
    else (this.filter as Record<string, unknown>)[key] = key === "limit" ? Number(value) : value;
    this.changed.fire();
  }

  clear(): void {
    for (const k of Object.keys(this.filter) as (keyof LogFilter)[]) delete this.filter[k];
    this.changed.fire();
  }

  async fetch(): Promise<void> {
    const filter: LogFilter = { since: this.config().window, ...this.filter, direction: "forward", limit: this.filter.limit ?? 200 };
    this.channel.show(true);
    this.channel.info(`── fetch ${describe(filter)}`);
    await this.append(filter, true);
  }

  toggleTail(): boolean {
    if (this.tailing) {
      clearInterval(this.tailing);
      this.tailing = null;
      this.channel.info("── tail stopped");
      this.changed.fire();
      return false;
    }
    this.lastTs = null;
    this.channel.show(true);
    this.channel.info(`── tail ${describe(this.filter)} every ${this.config().tailSeconds}s`);
    const tick = () => void this.append({ ...this.filter, since: this.lastTs ?? this.config().window, direction: "forward", limit: 500 }, false);
    tick();
    this.tailing = setInterval(tick, this.config().tailSeconds * 1000);
    this.changed.fire();
    return true;
  }

  private async append(filter: LogFilter, fresh: boolean): Promise<void> {
    if (fresh) {
      this.seen.clear();
    }
    let lines: LogLine[];
    try {
      const r = await this.api.logs(filter);
      lines = r.lines;
      if (r.truncated && fresh) this.channel.warn(`(truncated at ${lines.length} lines; narrow the window or filters)`);
    } catch (err) {
      if (err instanceof NotSignedIn) {
        this.channel.warn("not signed in");
        if (this.tailing) this.toggleTail();
        return;
      }
      const msg = err instanceof ApiError ? `${err.status} ${err.message}` : String(err);
      this.channel.error(`log fetch failed: ${msg}`);
      if (err instanceof ApiError && err.status === 503 && this.tailing) {
        // the store is down: back off by stopping; the next toggle restarts
        this.toggleTail();
      }
      return;
    }
    for (const line of lines) {
      const key = `${line.ts}|${line.message}`;
      if (this.seen.has(key)) continue;
      this.seen.add(key);
      if (line.ts && (!this.lastTs || line.ts > this.lastTs)) this.lastTs = line.ts;
      if (line.rid && !this.recentRids.includes(line.rid)) this.recentRids = [line.rid, ...this.recentRids].slice(0, 20);
      const text = `${line.at} ${line.logger} | ${line.message}`;
      switch (line.level) {
        case "DEBUG":
          this.channel.debug(text);
          break;
        case "WARNING":
          this.channel.warn(text);
          break;
        case "ERROR":
        case "CRITICAL":
          this.channel.error(text);
          break;
        default:
          this.channel.info(text);
      }
    }
    if (this.seen.size > 5000) this.seen = new Set([...this.seen].slice(-2500));
  }

  dispose(): void {
    if (this.tailing) clearInterval(this.tailing);
    this.channel.dispose();
  }
}
