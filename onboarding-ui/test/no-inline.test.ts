import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// The page is served under `script-src 'self'; style-src 'self'` and must never hold a token.
describe("the page fits its Content-Security-Policy", () => {
  const html = readFileSync("src/index.html", "utf8");

  it("index.html has no inline script, style or event handler", () => {
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/i);
    expect(html).not.toMatch(/<script[^>]*>[^<]*\S[^<]*<\/script>/i);
    expect(html).not.toMatch(/\sstyle=|<style|\son[a-z]+=/i);
  });

  it("index.html loads only its own relative files", () => {
    const refs = [...html.matchAll(/\b(?:src|href)="([^"]*)"/g)].map((m) => m[1]);
    expect(refs.sort()).toEqual(["main.js", "styles.css"]);
  });

  it("index.html has a noscript line and the mount point", () => {
    expect(html).toMatch(/<noscript>[^<]+<\/noscript>/);
    expect(html).toContain('<div id="root">');
  });

  it("styles.css fetches nothing", () => {
    expect(readFileSync("src/styles.css", "utf8")).not.toMatch(/url\(|@import/i);
  });

  const sources = readdirSync("src").filter((f) => /\.tsx?$/.test(f));
  it("finds the sources", () => {
    expect(sources).toContain("main.tsx");
    expect(sources).toContain("api.ts");
  });
  for (const file of sources) {
    it(`${file} uses no storage, cookie, markup injection, eval or inline style`, () => {
      const src = readFileSync(`src/${file}`, "utf8");
      expect(src).not.toMatch(/localStorage|sessionStorage|document\.cookie|dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b|new Function/);
      expect(src).not.toMatch(/\sstyle=/);
      // The invitation is a cookie nginx checks; the page never reads a token from the URL.
      expect(src).not.toMatch(/location\.(search|hash|href)|URLSearchParams|history\.(push|replace)State/);
    });
  }
});
