// Bundle the onboarding page into nginx/onboarding/ (served at the root of its own host).
// Not minified, so the committed output is reviewable; React's production build is selected
// explicitly because esbuild only does that by itself when minifying.
import { build } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";

const out = new URL("../nginx/onboarding/", import.meta.url).pathname;
mkdirSync(out, { recursive: true });
await build({
  bundle: true,
  format: "iife",
  target: "es2022",
  minify: false,
  sourcemap: false,
  legalComments: "none",
  jsx: "automatic",
  define: { "process.env.NODE_ENV": '"production"' },
  entryPoints: ["src/main.tsx"],
  outfile: out + "main.js",
});
copyFileSync("src/index.html", out + "index.html");
copyFileSync("src/styles.css", out + "styles.css");
console.log("wrote", out);
