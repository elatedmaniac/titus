import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { inboxCounts, sectionOf, tabs } from "../src/nav";
import type { Inbox } from "../src/tickets-api";

describe("the shared header", () => {
  it("links the tickets page's routes as hashes there and as /tickets/ elsewhere", () => {
    expect(tabs("tickets", "inbox").map((t) => [t.label, t.href])).toEqual([
      ["Inbox", "#/"], ["Goals", "#/goals"], ["Approvals", "#/approvals"], ["Tickets", "#/tickets"], ["Settings", "/settings/"],
    ]);
    expect(tabs("settings", "settings").map((t) => t.href)).toEqual([
      "/tickets/#/", "/tickets/#/goals", "/tickets/#/approvals", "/tickets/#/tickets", "/settings/",
    ]);
  });
  it("marks exactly the current section", () => {
    for (const page of ["tickets", "settings"] as const) {
      for (const s of ["inbox", "goals", "approvals", "tickets", "settings"] as const) {
        expect(tabs(page, s).filter((t) => t.current).map((t) => t.section)).toEqual([s]);
      }
    }
    expect(tabs("tickets", null).some((t) => t.current)).toBe(false);
  });
  it("puts a ticket and the list under Tickets", () => {
    expect(["inbox", "goals", "approvals", "list", "ticket"].map(sectionOf)).toEqual(["inbox", "goals", "approvals", "tickets", "tickets"]);
  });
  it("counts what waits in each tab from the inbox reply", () => {
    const data = {
      email: "me@example.com", questions: [{}, {}], approvals: [{ id: "APR-1" }], proposals: [{}], blocked: [],
      goals: [{ id: "TKT-1", waiting: true }, { id: "TKT-2", waiting: false }, { id: "TKT-3" }],
    } as unknown as Inbox;
    const counts = inboxCounts(data);
    expect(counts).toEqual({ inbox: 3, goals: 2, approvals: 1 });
    expect(tabs("settings", "settings", counts).map((t) => t.label)).toEqual(["Inbox (3)", "Goals (2)", "Approvals (1)", "Tickets", "Settings"]);
  });
  it("is drawn from one place: no page writes its own tabs", () => {
    for (const page of ["index.html", "tickets.html"]) {
      const html = readFileSync(`src/${page}`, "utf8");
      expect(html).toMatch(/<header class="bar">[\s\S]*<nav id="sections"><\/nav>[\s\S]*<\/header>/);
      expect(html).not.toMatch(/href="#\/|href="\/tickets\/|href="\/settings\/"/);
    }
  });
});
