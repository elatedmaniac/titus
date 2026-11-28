// Bundle the pages into nginx/: the settings page at /settings/ and the tickets page at
// /tickets/ (both served by nginx/nginx.conf).
import { build } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";

const options = { bundle: true, format: "iife", target: "es2022", minify: false, sourcemap: false, legalComments: "none" };

const settings = new URL("../nginx/settings/", import.meta.url).pathname;
mkdirSync(settings, { recursive: true });
await build({ ...options, entryPoints: ["src/main.ts"], outfile: settings + "main.js" });
copyFileSync("src/index.html", settings + "index.html");
copyFileSync("src/styles.css", settings + "styles.css");
console.log("wrote", settings);

const tickets = new URL("../nginx/tickets/", import.meta.url).pathname;
mkdirSync(tickets, { recursive: true });
await build({ ...options, entryPoints: ["src/tickets.ts"], outfile: tickets + "tickets.js" });
copyFileSync("src/tickets.html", tickets + "index.html");
copyFileSync("src/styles.css", tickets + "styles.css");
copyFileSync("src/tickets.css", tickets + "tickets.css");
console.log("wrote", tickets);
