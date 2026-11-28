// DOM helpers shared by the chat and trace webviews. Text from the API (answers, tool
// arguments, approval details) only ever lands through textContent.

import { type Block, type Inline, parseMarkdown } from "../src/model/markdown";
import { type Bar, toolHue, waterfall } from "../src/model/waterfall";

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function fmtMs(n: number): string {
  if (!Number.isFinite(n)) return "";
  if (n < 1000) return `${Math.round(n)} ms`;
  if (n < 60_000) return `${(n / 1000).toFixed(1)} s`;
  return `${Math.floor(n / 60_000)}m ${Math.round((n % 60_000) / 1000)}s`;
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function inline(parent: HTMLElement, parts: Inline[], onLink: (href: string) => void): void {
  for (const p of parts) {
    if (p.t === "text") parent.append(document.createTextNode(p.v));
    else if (p.t === "code") parent.append(el("code", undefined, p.v));
    else if (p.t === "bold") parent.append(el("strong", undefined, p.v));
    else {
      const a = el("a", "link", p.v);
      a.title = p.href;
      a.tabIndex = 0;
      a.onclick = (e) => {
        e.preventDefault();
        onLink(p.href);
      };
      parent.append(a);
    }
  }
}

/** The answer's body and, separately, its `-# ` footer lines. */
export function renderMarkdown(src: string, onLink: (href: string) => void): { body: HTMLElement; meta: Block[] } {
  const body = el("div");
  const meta: Block[] = [];
  let list: HTMLElement | null = null;
  for (const b of parseMarkdown(src)) {
    if (b.t !== "li") list = null;
    if (b.t === "meta") {
      meta.push(b);
      continue;
    }
    if (b.t === "code") {
      body.append(el("pre", "code", b.v));
    } else if (b.t === "li") {
      const tag = b.ordered ? "ol" : "ul";
      if (!list || list.tagName.toLowerCase() !== tag) {
        list = el(tag);
        body.append(list);
      }
      const li = el("li");
      inline(li, b.inl, onLink);
      list.append(li);
    } else {
      const node = b.t === "h" ? el(b.level <= 2 ? "h3" : "h4") : b.t === "quote" ? el("blockquote") : el("p");
      inline(node, b.inl, onLink);
      body.append(node);
    }
  }
  return { body, meta };
}

export function renderMeta(meta: Block[], onLink: (href: string) => void): HTMLElement | null {
  if (!meta.length) return null;
  const box = el("div");
  for (const m of meta) {
    if (m.t !== "meta") continue;
    const line = el("div", "meta-line");
    inline(line, m.inl, onLink);
    box.append(line);
  }
  return box;
}

export interface ChipTool {
  name: string;
  outcome: string;
  ms?: number | null;
  args?: string;
}

export function toolChip(t: ChipTool, fresh = false): HTMLElement {
  const bad = /error|refused|denied|timeout|failed/.test(t.outcome);
  const empty = t.outcome === "empty";
  const chip = el("span", `chip${bad ? " err" : empty ? " empty" : ""}${fresh ? " new" : ""}`);
  chip.style.setProperty("--hue", String(toolHue(t.name)));
  chip.title = `${t.name}${t.args ? `(${t.args})` : ""} → ${t.outcome}${t.ms ? ` · ${fmtMs(t.ms)}` : ""}`;
  chip.append(el("span", "dot"), el("span", undefined, t.name));
  if (t.args) chip.append(el("span", "args", t.args));
  if (t.ms) chip.append(el("span", "ms", fmtMs(t.ms)));
  return chip;
}

export function renderWaterfall(
  tools: { seq: number; name: string; outcome: string; ms: number; finished?: string | null; args?: string }[],
  compact = false,
): HTMLElement {
  const { bars, spanMs } = waterfall(tools);
  const box = el("div", `wf${compact ? " compact" : ""}`);
  if (!bars.length) return box;
  const axis = el("div", "axis");
  for (const q of [0, 0.25, 0.5, 0.75, 1]) axis.append(el("span", undefined, q === 0 ? "0" : fmtMs(spanMs * q)));
  box.append(axis);
  const byseq = new Map(tools.map((t) => [t.seq, t]));
  for (const b of bars) box.append(waterfallRow(b, byseq.get(b.seq)?.args));
  return box;
}

function waterfallRow(b: Bar, args?: string): HTMLElement {
  const row = el("div", "row");
  const name = el("div", "name");
  name.append(el("span", "n", String(b.seq).padStart(2, "0")), document.createTextNode(b.name));
  name.title = args ? `${b.name}(${args})` : b.name;
  const track = el("div", "track");
  const bad = /error|refused|denied|timeout|failed/.test(b.outcome);
  const bar = el("div", `bar${bad ? " err" : b.outcome === "empty" ? " empty" : ""}${b.left + b.width > 78 ? " flip" : ""}`);
  bar.style.setProperty("--hue", String(toolHue(b.name)));
  bar.style.left = `${b.left}%`;
  bar.style.width = `${b.width}%`;
  bar.title = `${b.name} → ${b.outcome} · ${fmtMs(b.ms)}`;
  bar.append(el("span", "ms", `${fmtMs(b.ms)}${bad ? ` · ${b.outcome}` : ""}`));
  track.append(bar);
  row.append(name, track);
  return row;
}

const VERDICTS = ["proved", "contradicted", "unsupported", "stale", "mistranslated"] as const;

export function renderVerdictBar(counts: Partial<Record<(typeof VERDICTS)[number] | "claims", number>>): HTMLElement | null {
  const total = VERDICTS.reduce((s, k) => s + (counts[k] ?? 0), 0);
  if (!total) return null;
  const box = el("div");
  const stack = el("div", "stack");
  const legend = el("div", "legend");
  for (const k of VERDICTS) {
    const n = counts[k] ?? 0;
    if (!n) continue;
    const seg = el("span", k);
    seg.style.width = `${(n / total) * 100}%`;
    seg.title = `${n} ${k}`;
    stack.append(seg);
    legend.append(el("span", `badge ${k}`, `${n} ${k}`));
  }
  box.append(stack, legend);
  return box;
}

export function statePill(state: string): HTMLElement {
  return el("span", `pill ${state}`, state.replace("_", " "));
}
