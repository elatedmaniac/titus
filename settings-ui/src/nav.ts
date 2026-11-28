// The header's section tabs, the one definition both pages draw (tickets.html and index.html
// hold only an empty <nav id="sections">). Inbox, Goals, Approvals and Tickets are hash
// routes of the tickets page; Settings is its own page.
import { el } from "./dom";
import { tabLabel } from "./ticket-format";
import type { Inbox } from "./tickets-api";

export type Page = "tickets" | "settings";
export type Section = "inbox" | "goals" | "approvals" | "tickets" | "settings";
export interface Tab { section: Section; label: string; href: string; current: boolean }

const TABS: ReadonlyArray<{ section: Section; label: string; route: string | null }> = [
  { section: "inbox", label: "Inbox", route: "#/" },
  { section: "goals", label: "Goals", route: "#/goals" },
  { section: "approvals", label: "Approvals", route: "#/approvals" },
  { section: "tickets", label: "Tickets", route: "#/tickets" },
  { section: "settings", label: "Settings", route: null },
];

/** The section a tickets-page route belongs to: a list or a single ticket is under Tickets. */
export function sectionOf(view: string): Section {
  return view === "inbox" || view === "goals" || view === "approvals" ? view : "tickets";
}

/** What waits in each counted tab, from the one /api/inbox reply. Goals counts only what
 *  waits on the owner (an older server sends no `waiting`: every goal it lists waits). */
export function inboxCounts(data: Inbox): Partial<Record<Section, number>> {
  return {
    inbox: data.questions.length + data.proposals.length + data.blocked.length,
    goals: (data.goals ?? []).filter((g) => g.waiting ?? true).length,
    approvals: data.approvals.length,
  };
}

/** The tabs as drawn on `page`: from the tickets page the routes are bare hashes, from any
 *  other page they lead to /tickets/. */
export function tabs(page: Page, current: Section | null, counts: Partial<Record<Section, number>> = {}): Tab[] {
  return TABS.map((t) => ({
    section: t.section,
    label: tabLabel(t.label, counts[t.section] ?? 0),
    href: t.route === null ? "/settings/" : page === "tickets" ? t.route : `/tickets/${t.route}`,
    current: t.section === current,
  }));
}

let drawn: { page: Page; current: Section | null; counts: Partial<Record<Section, number>> } | null = null;

/** Draw the tabs into #sections, or bring the drawn ones up to date. Links are created once
 *  and then edited in place, so a link that has keyboard focus keeps it across a route
 *  change. The current one carries aria-current="page". */
export function drawNav(page: Page, current: Section | null, counts?: Partial<Record<Section, number>>): void {
  const nav = document.getElementById("sections");
  if (!nav) return;
  drawn = { page, current, counts: counts ?? drawn?.counts ?? {} };
  nav.setAttribute("aria-label", "Sections");
  for (const t of tabs(page, current, drawn.counts)) {
    let a = nav.querySelector<HTMLAnchorElement>(`a[data-section="${t.section}"]`);
    if (!a) nav.append(a = el("a", { href: t.href, "data-section": t.section }));
    if (a.textContent !== t.label) a.textContent = t.label;
    if (t.current) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
}

/** Fill in the counts on the tabs already drawn. */
export function showCounts(data: Inbox): void {
  if (drawn) drawNav(drawn.page, drawn.current, inboxCounts(data));
}
