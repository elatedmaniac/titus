// The bot's log messages are `kind key=value …` (app/logs_api.py parses them server-side;
// this mirrors it for lines the extension renders or highlights itself).

const PAIR = /([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\S*)/g;
export const RID = /^[0-9a-f]{6,32}$/;
const RID_IN_LINE = /\brid=([0-9a-f]{6,32})\b/;

export interface Parsed {
  kind: string;
  fields: Record<string, string>;
  rid: string | null;
}

export function logfmt(message: string): Parsed {
  const matches = [...message.matchAll(PAIR)];
  const first = matches[0];
  const kind = (first ? message.slice(0, first.index) : message).trim();
  const fields: Record<string, string> = {};
  matches.forEach((m, i) => {
    const key = m[1] as string;
    let value = m[2] as string;
    const start = (m.index as number) + key.length + 1;
    const next = matches[i + 1];
    const end = next ? (next.index as number) : message.length;
    if (value.length >= 2 && (value[0] === '"' || value[0] === "'") && value[value.length - 1] === value[0]) {
      value = value.slice(1, -1);
    } else {
      value = message.slice(start, end).trim();
    }
    fields[key] = value;
  });
  const rid = fields["rid"] && RID.test(fields["rid"]) ? fields["rid"] : (RID_IN_LINE.exec(message)?.[1] ?? null);
  return { kind, fields, rid };
}

/** A relative window such as 15m / 2h / 3d, or an ISO-8601 time: what /api/logs accepts. */
export function isWhen(value: string): boolean {
  return /^\d{1,6}[smhd]$/.test(value) || !Number.isNaN(Date.parse(value));
}
