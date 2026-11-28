// Two bundles: the extension host (Node, cjs, `vscode` external) and the trace webview
// script (browser, iife, nothing from `vscode`). `--watch` rebuilds on change.
import * as esbuild from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";

const watch = process.argv.includes("--watch");

// The webviews' shared stylesheet travels beside their scripts.
const copyCss = {
  name: "copy-css",
  setup(build) {
    build.onEnd(async () => {
      await mkdir("dist/media", { recursive: true });
      await copyFile("media/titus.css", "dist/media/titus.css");
    });
  },
};

const extension = {
  entryPoints: ["src/extension.ts"],
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node22",
  outfile: "dist/extension.js",
  external: ["vscode"],
  sourcemap: true,
  logLevel: "info",
};

const webview = {
  entryPoints: ["media/trace.ts", "media/chat.ts", "media/rules.ts"],
  bundle: true,
  platform: "browser",
  format: "iife",
  target: "es2022",
  outdir: "dist/media",
  sourcemap: true,
  logLevel: "info",
  plugins: [copyCss],
};

if (watch) {
  const contexts = await Promise.all([esbuild.context(extension), esbuild.context(webview)]);
  await Promise.all(contexts.map((c) => c.watch()));
  console.log("watching…");
} else {
  await Promise.all([esbuild.build(extension), esbuild.build(webview)]);
}
