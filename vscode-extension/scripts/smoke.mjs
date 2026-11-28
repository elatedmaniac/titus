// A contract-drift check without a token or a network: the routes the extension calls must
// exist in a recorded openapi.json (test/fixtures/openapi.json).
//
//   node scripts/smoke.mjs                      check the recorded contract
//   node scripts/smoke.mjs --refresh [<url>]    record it again from a live agent, then check
//
// `--refresh` takes the agent's base URL as its argument or from TITUS_AGENT_URL and a bearer
// token from TITUS_AGENT_TOKEN; no host is built in. The recorded copy names a placeholder
// host, not the one it was fetched from.
import { readFileSync, writeFileSync } from "node:fs";

const FIXTURE = new URL("../test/fixtures/openapi.json", import.meta.url);
const PLACEHOLDER = "https://agent.example.com";

const args = process.argv.slice(2);
if (args[0] === "--refresh") {
  const base = (args[1] ?? process.env.TITUS_AGENT_URL ?? "").trim().replace(/\/+$/, "");
  const token = process.env.TITUS_AGENT_TOKEN ?? "";
  if (!/^https:\/\/\S+$/.test(base)) {
    console.error("smoke --refresh: no agent URL. Pass an https URL as the argument or set TITUS_AGENT_URL.");
    process.exit(2);
  }
  if (!token) {
    console.error("smoke --refresh: no token. Set TITUS_AGENT_TOKEN to a bearer token for the agent.");
    process.exit(2);
  }
  const r = await fetch(`${base}/api/openapi.json`, { headers: { authorization: `Bearer ${token}`, accept: "application/json", "user-agent": "titus-agent-vscode/smoke" } });
  if (!r.ok) {
    console.error(`smoke --refresh: ${base}/api/openapi.json answered ${r.status}`);
    process.exit(1);
  }
  const fetched = await r.json();
  fetched.servers = [{ url: PLACEHOLDER }];
  writeFileSync(FIXTURE, JSON.stringify(fetched, null, 1) + "\n");
  console.log(`recorded ${FIXTURE.pathname}`);
} else if (args.length) {
  console.error("usage: node scripts/smoke.mjs [--refresh [<https url>]]");
  process.exit(2);
}

const spec = JSON.parse(readFileSync(FIXTURE, "utf8"));
const needed = [
  ["get", "/api/identity"],
  ["get", "/api/sessions"],
  ["get", "/api/sessions/{name}"],
  ["delete", "/api/sessions/{name}"],
  ["post", "/api/sessions/{name}/prompts"],
  ["get", "/api/sessions/{name}/events"],
  ["post", "/api/sessions/{name}/approvals/{approval_id}"],
  ["get", "/api/logs"],
  ["get", "/api/traces"],
  ["get", "/api/traces/{rid}"],
  ["get", "/api/sessions/{name}/trace"],
  // The rules workbench (docs/rules-api.md).
  ["get", "/api/rules/programs"],
  ["post", "/api/rules/check"],
  ["get", "/api/rules/facts"],
  ["post", "/api/rules/eval"],
  ["post", "/api/rules/score"],
  ["post", "/api/rules/propose"],
  ["post", "/api/rules/source/check"],
  ["post", "/api/rules/source/send"],
  ["post", "/api/rules/source/project"],
  ["post", "/api/rules/source/register"],
  ["delete", "/api/rules/source/register/{id}"],
];
const missing = needed.filter(([method, path]) => !spec.paths?.[path]?.[method]);
if (missing.length) {
  console.error("routes the extension uses are missing from the recorded contract:", missing);
  process.exit(1);
}
for (const schema of ["Session", "Approval", "Trace", "LogsResponse"]) {
  if (!spec.components?.schemas?.[schema]) {
    console.error(`schema ${schema} missing from the recorded contract`);
    process.exit(1);
  }
}
console.log(`contract ok: ${needed.length} routes present (openapi ${spec.info?.version ?? "?"})`);
