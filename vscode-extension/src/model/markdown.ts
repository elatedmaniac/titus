// A small, safe markdown reader for the agent's answers. It produces tokens, never HTML:
// the webview builds DOM nodes from them with textContent, so nothing the model writes is
// ever parsed as markup. Covers what the bot writes: paragraphs, headings, lists, quotes,
// fenced code, `code`, **bold**, [links](https://…), and Discord's `-# ` subtext lines
// (the claim-check and tool-ledger footers), which become `meta` blocks.

export type Inline =
  | { t: "text"; v: string }
  | { t: "code"; v: string }
  | { t: "bold"; v: string }
  | { t: "link"; v: string; href: string };

export type Block =
  | { t: "p"; inl: Inline[] }
  | { t: "h"; level: number; inl: Inline[] }
  | { t: "li"; inl: Inline[]; ordered: boolean }
  | { t: "quote"; inl: Inline[] }
  | { t: "code"; lang: string; v: string }
  | { t: "meta"; inl: Inline[] };

const INLINE = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\[([^\]\n]+)\]\((https?:\/\/[^)\s]+)\))/g;

export function parseInline(s: string): Inline[] {
  const out: Inline[] = [];
  let last = 0;
  for (const m of s.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push({ t: "text", v: s.slice(last, at) });
    if (m[1]) out.push({ t: "code", v: m[1].slice(1, -1) });
    else if (m[2]) out.push({ t: "bold", v: m[2].slice(2, -2) });
    else if (m[3]) out.push({ t: "link", v: m[4] ?? "", href: m[5] ?? "" });
    last = at + m[0].length;
  }
  if (last < s.length) out.push({ t: "text", v: s.slice(last) });
  return out;
}

export function parseMarkdown(src: string): Block[] {
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  const blocks: Block[] = [];
  let para: string[] = [];
  const flush = () => {
    if (para.length) blocks.push({ t: "p", inl: parseInline(para.join(" ")) });
    para = [];
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const fence = /^```\s*([\w+-]*)\s*$/.exec(line);
    if (fence) {
      flush();
      const body: string[] = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i] ?? "")) body.push(lines[i++] ?? "");
      blocks.push({ t: "code", lang: fence[1] ?? "", v: body.join("\n") });
      continue;
    }
    if (!line.trim()) {
      flush();
      continue;
    }
    let m: RegExpExecArray | null;
    if ((m = /^-#\s+(.*)$/.exec(line))) {
      flush();
      blocks.push({ t: "meta", inl: parseInline(m[1] ?? "") });
    } else if ((m = /^(#{1,4})\s+(.*)$/.exec(line))) {
      flush();
      blocks.push({ t: "h", level: (m[1] ?? "#").length, inl: parseInline(m[2] ?? "") });
    } else if ((m = /^\s*[-*•]\s+(.*)$/.exec(line))) {
      flush();
      blocks.push({ t: "li", inl: parseInline(m[1] ?? ""), ordered: false });
    } else if ((m = /^\s*\d+[.)]\s+(.*)$/.exec(line))) {
      flush();
      blocks.push({ t: "li", inl: parseInline(m[1] ?? ""), ordered: true });
    } else if ((m = /^>\s?(.*)$/.exec(line))) {
      flush();
      blocks.push({ t: "quote", inl: parseInline(m[1] ?? "") });
    } else {
      para.push(line.trim());
    }
  }
  flush();
  return blocks;
}
