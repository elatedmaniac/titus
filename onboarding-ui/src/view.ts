// What the page shows, decided from what the server said and where the link request stands.
// Pure: no DOM, no clock, no fetch. Components render a View and nothing else.

import type { Failure, Session } from "./api";
import { copy } from "./copy";

export type Load =
  | { kind: "loading" }
  | { kind: "ready"; session: Session }
  | { kind: "failed"; failure: Failure };

export type LinkStatus =
  | { kind: "idle" }
  | { kind: "pending" }
  /** The link arrived and the browser is on its way to it. */
  | { kind: "redirecting" }
  | { kind: "failed"; failure: Failure };

export const IDLE: LinkStatus = { kind: "idle" };

export interface SetupView {
  kind: "setup";
  complete: boolean;
  lead: string;
  who: { label: string; value: string }[];
  connect: {
    title: string;
    done: boolean;
    doneText: string | null;
    button: { label: string; disabled: boolean } | null;
    /** Which Google account to use, or what to do after an unlink; null once connected. */
    account: string | null;
    notes: string[];
    shares: string | null;
    status: string | null;
    statusIsError: boolean;
    /** Offered only while linked. */
    unlink: { label: string; href: string; note: string } | null;
  };
  /** null when the Google data feature is off. */
  data: { title: string; label: string; href: string; enabled: boolean; note: string; hint: string | null } | null;
  discord: { title: string; text: string; tickets: { label: string; href: string; note: string } | null };
  expiry: string;
}

export type View =
  | { kind: "loading" }
  | { kind: "ended" }
  | { kind: "unreachable"; message: string }
  | SetupView;

export function formatLocal(unixSeconds: number): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" }).format(new Date(unixSeconds * 1000));
}

function message(failure: Failure): string {
  return failure === "busy" ? copy.failure.busy : failure === "network" ? copy.failure.network : copy.failure.unavailable;
}

/** Fold one session reply into the page's state. A passing failure (network, 5xx) keeps a
 *  session that is already on screen; an ended invitation always replaces it. */
export function nextLoad(prev: Load, result: { session: Session } | { failure: Failure }): Load {
  if ("session" in result) return { kind: "ready", session: result.session };
  if (result.failure !== "ended" && prev.kind === "ready") return prev;
  return { kind: "failed", failure: result.failure };
}

export function viewModel(load: Load, link: LinkStatus, formatTime: (unixSeconds: number) => string = formatLocal): View {
  if (load.kind === "loading") return { kind: "loading" };
  if ((load.kind === "failed" && load.failure === "ended") || (link.kind === "failed" && link.failure === "ended")) return { kind: "ended" };
  if (load.kind === "failed") return { kind: "unreachable", message: message(load.failure) };

  const s = load.session;
  const linked = s.state === "linked";
  const unlinked = s.state === "unlinked";
  // The invitation is used either way: only an unused one can start the Google sign-in.
  const used = linked || unlinked;
  const when = formatTime(s.expires_at);

  const who: SetupView["who"] = [];
  if (s.discord_tag !== null) who.push({ label: copy.who.discord, value: s.discord_tag });
  who.push({ label: copy.who.tier, value: copy.tiers[s.tier] ?? s.tier });
  if (s.email !== null) who.push({ label: copy.who.google, value: s.email });

  let status: string | null = null;
  if (!used) {
    if (link.kind === "pending") status = copy.connect.pending;
    else if (link.kind === "redirecting") status = copy.connect.redirecting;
    else if (link.kind === "failed") status = message(link.failure);
  }

  return {
    kind: "setup",
    complete: linked,
    lead: linked ? copy.lead.linked : unlinked ? copy.lead.unlinked : copy.lead.invited,
    who,
    connect: {
      title: copy.connect.title,
      done: linked,
      doneText: linked ? copy.connect.done : null,
      button: used ? null : { label: copy.connect.button, disabled: link.kind === "pending" || link.kind === "redirecting" },
      account: linked ? null : unlinked ? copy.connect.unlinked : s.email !== null ? copy.connect.accountNamed(s.email) : copy.connect.accountAny,
      notes: used ? [] : copy.connect.notes,
      shares: used ? null : copy.connect.shares,
      status,
      statusIsError: !used && link.kind === "failed",
      unlink: linked && s.unlink_url !== null ? { label: copy.connect.unlink.button, href: s.unlink_url, note: copy.connect.unlink.note } : null,
    },
    data: s.google_data_url === null ? null : {
      title: copy.data.title,
      label: copy.data.button,
      href: s.google_data_url,
      enabled: linked,
      note: copy.data.note,
      hint: linked ? null : copy.data.locked,
    },
    discord: {
      title: copy.discord.title,
      text: linked ? copy.discord.linked : unlinked ? copy.discord.unlinked : copy.discord.invited,
      tickets: linked && s.tickets_url !== null ? { label: copy.discord.tickets.button, href: s.tickets_url, note: copy.discord.tickets.note } : null,
    },
    expiry: used ? copy.expiry.linked(when) : copy.expiry.invited(when),
  };
}
