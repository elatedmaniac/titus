// Where each tool call sits on a turn's timeline. A call's end is the time the harness
// recorded it finished and its start is that minus its duration; with no end times (a
// trace rebuilt from logs without them) the calls are laid end to end in order.

export interface ToolLike {
  seq: number;
  name: string;
  outcome: string;
  ms: number;
  finished?: string | null;
}

export interface Bar {
  seq: number;
  name: string;
  outcome: string;
  ms: number;
  left: number; // percent of the span
  width: number; // percent of the span, at least MIN_WIDTH
}

export const MIN_WIDTH = 0.8;

export function waterfall(tools: ToolLike[]): { bars: Bar[]; spanMs: number } {
  const sorted = [...tools].sort((a, b) => a.seq - b.seq);
  if (!sorted.length) return { bars: [], spanMs: 0 };
  const ends = sorted.map((t) => (t.finished ? Date.parse(t.finished) : NaN));
  let starts: number[];
  let stops: number[];
  if (ends.every((e) => Number.isFinite(e))) {
    stops = ends;
    starts = sorted.map((t, i) => (ends[i] as number) - Math.max(0, t.ms));
  } else {
    starts = [];
    stops = [];
    let at = 0;
    for (const t of sorted) {
      starts.push(at);
      at += Math.max(0, t.ms);
      stops.push(at);
    }
  }
  const t0 = Math.min(...starts);
  const t1 = Math.max(...stops);
  const span = Math.max(t1 - t0, 1);
  const bars = sorted.map((t, i) => {
    const left = (((starts[i] as number) - t0) / span) * 100;
    const width = Math.max(MIN_WIDTH, (Math.max(0, t.ms) / span) * 100);
    return { seq: t.seq, name: t.name, outcome: t.outcome, ms: t.ms, left: Math.min(left, 100 - MIN_WIDTH), width: Math.min(width, 100) };
  });
  return { bars, spanMs: t1 - t0 };
}

/** A stable hue per tool name, from a small neon palette, so a tool keeps its colour. */
export const HUES = [186, 312, 62, 140, 268, 24, 210, 340];
export function toolHue(name: string): number {
  let h = 0;
  for (const c of name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return HUES[h % HUES.length] as number;
}

export function totalMs(tools: { ms: number }[]): number {
  return tools.reduce((s, t) => s + Math.max(0, t.ms), 0);
}
