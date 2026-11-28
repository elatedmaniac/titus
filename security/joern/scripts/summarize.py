"""Turn flows2.jsonl (bot + docling) into review.md: sink table, unsanitized list, before/after."""

import json
from collections import Counter, defaultdict
from pathlib import Path

here = Path(__file__).parent


def load(name):
    p = here / name
    return (
        [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
        if p.exists()
        else []
    )


old = {"bot": load("bot.flows.jsonl"), "docling": load("docling.flows.jsonl")}
new = {"bot": load("bot.flows2.jsonl"), "docling": load("docling.flows2.jsonl")}

out = []
out.append("# Joern pass 2 review\n")
out.append("## Before / after\n")
out.append(
    "| CPG | pass-1 flows (broad sinks) | pass-2 flows (narrow sinks) | user-origin | tool-origin | unsanitized |"
)
out.append("|---|---|---|---|---|---|")
for k in ("bot", "docling"):
    n = new[k]
    out.append(
        f"| {k} | {len(old[k])} | {len(n)} | {sum(f['origin'] == 'user' for f in n)} | "
        f"{sum(f['origin'] == 'tool' for f in n)} | {sum(not f['sanitized'] for f in n)} |"
    )

out.append("\n## Sink table (pass 2)\n")
out.append("| CPG | sink class | flows | unsanitized | distinct sinks |")
out.append("|---|---|---|---|---|")
unsan = defaultdict(list)
for k in ("bot", "docling"):
    by = defaultdict(list)
    for f in new[k]:
        by[f["sink_class"]].append(f)
    for cls in sorted(by):
        rows = by[cls]
        u = [f for f in rows if not f["sanitized"]]
        sinks = {(f["sink_file"], f["sink_line"]) for f in rows}
        out.append(f"| {k} | {cls} | {len(rows)} | {len(u)} | {len(sinks)} |")
        unsan[(k, cls)] = u

out.append("\n## Unsanitized flows, in full (sql-param excluded: parameterised)\n")
out.append("| CPG | class | source (entry.param) | sink | path |")
out.append("|---|---|---|---|---|")
seen = set()
for (k, cls), rows in sorted(unsan.items()):
    if cls == "sql-param":
        continue
    for f in sorted(rows, key=lambda f: (f["sink_file"], f["sink_line"], f["source_method"])):
        key = (k, cls, f["source_method"], f["source"], f["sink_file"], f["sink_line"])
        if key in seen:
            continue
        seen.add(key)
        out.append(
            f"| {k} | {cls} | `{f['source_method']}.{f['source']}` | `{f['sink_file']}:{f['sink_line']}` "
            f"`{f['sink'][:90]}` | {f['path_methods'][:120]} |"
        )

out.append("\n## Sanitizers that fired\n")
c = Counter()
for k in new:
    for f in new[k]:
        for s in filter(None, f["sanitized"].split(";")):
            c[(k, s)] += 1
for (k, s), n in sorted(c.items()):
    out.append(f"- {k}: `{s}` on {n} flows")

out.append("\n## User-origin flows that reach a tool handler sink (bridge working)\n")
for f in new["bot"]:
    if f["origin"] == "user" and "dispatch" in f["path_methods"]:
        out.append(
            f"- `{f['source_method']}.{f['source']}` → `{f['sink_file']}:{f['sink_line']}` ({f['sink_class']}, {'sanitized: ' + f['sanitized'] if f['sanitized'] else 'UNSANITIZED'}) via {f['path_methods'][:140]}"
        )

(here / "review.md").write_text("\n".join(out) + "\n")
print("\n".join(out[:40]))
print("... wrote review.md")
