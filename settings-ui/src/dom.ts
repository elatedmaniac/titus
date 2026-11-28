// DOM construction without markup: every server value becomes a text node. No markup
// sink of any kind is used in this package (test/no-markup.test.ts checks).

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Record<string, string> = {}, children: Array<Node | string> = []): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(typeof c === "string" ? document.createTextNode(c) : c);
  return node;
}

export function clear(node: Element): void {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function when(ns: number | null | undefined): string {
  if (!ns) return "";
  return new Date(ns / 1e6).toISOString().slice(0, 10);
}

let timer: number | undefined;
export function notice(text: string, bad = false): void {
  const n = document.getElementById("notice");
  if (!n) return;
  n.textContent = text;
  n.className = "show" + (bad ? " bad" : "");
  if (timer) window.clearTimeout(timer);
  timer = window.setTimeout(() => { n.className = ""; }, 6000);
}
