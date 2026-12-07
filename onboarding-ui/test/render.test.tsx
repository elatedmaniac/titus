import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Session } from "../src/api";
import { Page } from "../src/components";
import { copy } from "../src/copy";
import { IDLE, viewModel, type LinkStatus, type Load } from "../src/view";

const base: Session = {
  state: "invited", tier: "operator", discord_tag: "Sam (@sam)", email: "sam@example.com",
  expires_at: 1_800_000_000, google_data_url: "https://data.example.com/consent?a=1&b=2", unlink_url: null, tickets_url: null,
};
const nothing = () => {};
function html(load: Load, link: LinkStatus = IDLE): string {
  return renderToStaticMarkup(<Page view={viewModel(load, link, () => "1 January")} onLink={nothing} onRetry={nothing} />);
}
const ready = (over: Partial<Session> = {}): Load => ({ kind: "ready", session: { ...base, ...over } });
/** Text as a reader sees it: tags dropped, entities decoded (`&amp;` last, so nothing decodes twice). */
const text = (markup: string) => markup.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

describe("the rendered page", () => {
  it("loading", () => {
    const out = html({ kind: "loading" });
    expect(out).toContain(`<h1>${copy.title}</h1>`);
    expect(text(out)).toContain(copy.loading);
    expect(out).not.toContain("<button");
  });

  it("invited: who, the three steps in order, the sign-in button and the expiry", () => {
    const out = html(ready());
    const seen = text(out);
    for (const s of ["Sam (@sam)", "Operator", "sam@example.com", copy.connect.title, copy.data.title, copy.discord.title, copy.connect.shares, copy.expiry.invited("1 January")]) {
      expect(seen).toContain(s);
    }
    expect(seen.indexOf(copy.connect.title)).toBeLessThan(seen.indexOf(copy.data.title));
    expect(seen.indexOf(copy.data.title)).toBeLessThan(seen.indexOf(copy.discord.title));
    expect(out).toMatch(new RegExp(`<button type="button" class="[^"]*primary[^"]*">${copy.connect.button}</button>`));
    expect(seen).not.toContain(copy.connect.done);
    expect(seen).not.toContain(copy.lead.linked);
  });

  it("invited: the Google data step is a disabled button, not a link", () => {
    const out = html(ready());
    expect(out).not.toContain("<a ");
    expect(out).toMatch(new RegExp(`<button type="button" class="[^"]*secondary[^"]*" disabled="">${copy.data.button}</button>`));
    expect(text(out)).toContain(copy.data.locked);
  });

  it("linked: Connected, no sign-in button, setup complete, and the Google data link", () => {
    const out = html(ready({ state: "linked" }));
    const seen = text(out);
    expect(seen).toContain(copy.connect.done);
    expect(seen).toContain(copy.lead.linked);
    expect(seen).toContain(copy.discord.linked);
    expect(out).not.toContain(`>${copy.connect.button}<`);
    expect(out).not.toContain("<button");
    const link = out.match(/<a [^>]*>/g) ?? [];
    expect(link).toHaveLength(1);
    expect(link[0]).toContain('href="https://data.example.com/consent?a=1&amp;b=2"');
    expect(link[0]).toContain('rel="noreferrer"');
  });

  it("google_data_url null: two steps and no Google data step", () => {
    for (const state of ["invited", "linked"] as const) {
      const out = html(ready({ state, google_data_url: null }));
      expect(text(out)).not.toContain(copy.data.title);
      expect(out).not.toContain("<a ");
      expect(out.match(/<li class="step/g)).toHaveLength(2);
    }
  });

  it("linked with both places: an unlink link in step 1 and a tickets link in the last step", () => {
    const out = html(ready({ state: "linked", google_data_url: null, unlink_url: "https://link.example.com/unlink", tickets_url: "https://agent.example.com/tickets/" }));
    const links = out.match(/<a [^>]*>[^<]*<\/a>/g) ?? [];
    expect(links).toHaveLength(2);
    expect(links[0]).toContain('href="https://link.example.com/unlink"');
    expect(links[0]).toContain(copy.connect.unlink.button);
    expect(links[1]).toContain('href="https://agent.example.com/tickets/"');
    expect(links[1]).toContain(copy.discord.tickets.button);
    // The tickets link sits in the Discord step, after the unlink link.
    expect(out.indexOf(copy.discord.title)).toBeLessThan(out.indexOf(links[1]!));
    expect(out).not.toContain("<button");
  });

  it("unlinked: no link and no button, and /login as code", () => {
    const out = html(ready({ state: "unlinked", google_data_url: null, unlink_url: "https://link.example.com/unlink", tickets_url: "https://agent.example.com/tickets/" }));
    expect(out).not.toContain("<a ");
    expect(out).not.toContain("<button");
    expect(out).toContain("<code>/login</code>");
    expect(text(out)).toContain(copy.lead.unlinked);
  });

  it("no email: the confirm sentence instead of an address", () => {
    const seen = text(html(ready({ email: null })));
    expect(seen).toContain(copy.connect.accountAny);
    expect(html(ready({ email: null }))).not.toContain(`<dt>${copy.who.google}</dt>`);
    expect(html(ready())).toContain(`<dt>${copy.who.google}</dt>`);
  });

  it("invitation ended: says so and how to get a new one, with no button", () => {
    const out = html({ kind: "failed", failure: "ended" });
    const seen = text(out);
    expect(seen).toContain(copy.ended.title);
    expect(out).toContain("<code>/login</code>");
    expect(seen).toContain("admin who invited you");
    expect(out).not.toContain("<button");
  });

  it("never loaded: the reason and a retry button", () => {
    const out = html({ kind: "failed", failure: "network" });
    expect(text(out)).toContain(copy.failure.network);
    expect(out).toContain(`>${copy.retry}</button>`);
  });

  it("request in flight: the button is disabled", () => {
    const out = html(ready(), { kind: "pending" });
    expect(out).toMatch(new RegExp(`<button type="button" class="[^"]*primary[^"]*" disabled="">${copy.connect.button}</button>`));
  });

  it("request failed: the message sits in a polite live region and the button is usable", () => {
    const out = html(ready(), { kind: "failed", failure: "busy" });
    expect(out).toMatch(/<p [^>]*role="status"[^>]*aria-live="polite"[^>]*>[^<]*few minutes[^<]*<\/p>/);
    expect(out).toMatch(new RegExp(`<button type="button" class="[^"]*primary[^"]*">${copy.connect.button}</button>`));
  });

  it("the live region is present before there is anything to say", () => {
    expect(html(ready())).toMatch(/<p [^>]*role="status"[^>]*aria-live="polite"[^>]*><\/p>/);
  });

  it("headings go h1 then h2 with no level skipped, and nothing carries an inline style", () => {
    for (const out of [html(ready()), html(ready({ state: "linked" })), html({ kind: "failed", failure: "ended" })]) {
      const levels = [...out.matchAll(/<h([1-6])/g)].map((m) => Number(m[1]));
      expect(levels[0]).toBe(1);
      expect(levels.slice(1).every((l) => l === 2)).toBe(true);
      expect(out).not.toMatch(/\sstyle=/);
    }
  });
});
