import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("the page never builds DOM from markup", () => {
  for (const file of readdirSync("src").filter((f) => f.endsWith(".ts"))) {
    it(file, () => {
      const src = readFileSync(`src/${file}`, "utf8");
      expect(src).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/);
    });
  }
  for (const page of ["index.html", "tickets.html"]) {
    it(`${page} has no inline script or style`, () => {
      const html = readFileSync(`src/${page}`, "utf8");
      expect(html).not.toMatch(/<script(?![^>]*\bsrc=)|\sstyle=|<style|\son[a-z]+=/i);
    });
  }
});
