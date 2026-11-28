#!/bin/sh
# The tool-origin taint pass over the bot as it is now: which tool arguments (what the model
# fills in) reach an exec, SQL, Cypher, file or HTTP sink, and whether a sanitizer model sits
# on the path. usage: security/joern/scripts/bot_pass.sh
#
# Builds a scratch copy of discord-bot/app with the generated dispatch bridge under
# security/joern/out (gitignored), parses it, prunes name-only call edges (bridge.sc) and runs
# taint2.sc. Results: out/bot.flows2.jsonl and out/bot.summary2.txt. User-origin flows (a
# message reaching a tool through the agent loop) need the agent pointed at the bridge by
# hand, as ../README.md describes; this script does not do that, so it passes no user entries.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
OUT=$ROOT/security/joern/out
IMG=ghcr.io/joernio/joern@sha256:fc4ff30b2e315be6a78c27ceb76048bd7c72721c75bccb993231d58cba716b65

python3 "$HERE/bridge_gen.py" --check
rm -rf "$OUT/bot_src" "$OUT/bot.cpg.bin"
mkdir -p "$OUT/bot_src/app"
cp "$ROOT"/discord-bot/app/*.py "$OUT/bot_src/app/"
cp "$HERE/_bridge.py" "$OUT/bot_src/app/_bridge.py"

docker run --rm --network none -v "$OUT":/out -e JAVA_OPTS="-Xmx6g" "$IMG" \
  joern-parse --language pythonsrc /out/bot_src -o /out/bot.cpg.bin

"$HERE/run.sh" bridge.sc cpgFile=/out/bot.cpg.bin
handlers=$(python3 -c '
import json, sys
spec = json.load(open(sys.argv[1]))["tools"]
print(",".join(sorted({entry["call"].split(".", 1)[1] for entry in spec.values()})))
' "$HERE/bridge_spec.json")
"$HERE/run.sh" taint2.sc cpgFile=/out/bot.cpg.bin userEntries=none "toolEntries=$handlers" \
  outFile=/out/bot.flows2.jsonl summaryFile=/out/bot.summary2.txt
cat "$OUT/bot.summary2.txt"
