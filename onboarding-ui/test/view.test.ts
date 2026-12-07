import { describe, expect, it } from "vitest";
import type { Session } from "../src/api";
import { copy } from "../src/copy";
import { IDLE, nextLoad, viewModel, type Load, type SetupView, type View } from "../src/view";

const invited: Session = {
  state: "invited", tier: "reader", discord_tag: "Sam (@sam)", email: "sam@example.com",
  expires_at: 1_800_000_000, google_data_url: "https://data.example.com/consent", unlink_url: null, tickets_url: null,
};
const ready = (over: Partial<Session> = {}): Load => ({ kind: "ready", session: { ...invited, ...over } });
const when = (s: number) => `T${s}`;
const setup = (v: View): SetupView => {
  if (v.kind !== "setup") throw new Error(`expected the setup view, got ${v.kind}`);
  return v;
};

describe("the view model", () => {
  it("is loading before the first session reply", () => {
    expect(viewModel({ kind: "loading" }, IDLE, when)).toEqual({ kind: "loading" });
  });

  it("invited with an email: names the address and offers the sign-in button", () => {
    const v = setup(viewModel(ready(), IDLE, when));
    expect(v.complete).toBe(false);
    expect(v.who).toEqual([
      { label: copy.who.discord, value: "Sam (@sam)" },
      { label: copy.who.tier, value: "Reader" },
      { label: copy.who.google, value: "sam@example.com" },
    ]);
    expect(v.connect.done).toBe(false);
    expect(v.connect.button).toEqual({ label: copy.connect.button, disabled: false });
    expect(v.connect.account).toBe(copy.connect.accountNamed("sam@example.com"));
    expect(v.connect.account).toContain("sam@example.com");
    expect(v.connect.notes.length).toBeGreaterThan(0);
    expect(v.connect.status).toBeNull();
    expect(v.expiry).toBe(copy.expiry.invited("T1800000000"));
  });

  it("invited without an email: no Google row, and the confirm-both-accounts sentence", () => {
    const v = setup(viewModel(ready({ email: null }), IDLE, when));
    expect(v.who.map((r) => r.label)).toEqual([copy.who.discord, copy.who.tier]);
    expect(v.connect.account).toBe(copy.connect.accountAny);
  });

  it("leaves out the Discord row when the tag is unknown and shows an unknown tier as sent", () => {
    const v = setup(viewModel(ready({ discord_tag: null, tier: "auditor" }), IDLE, when));
    expect(v.who[0]).toEqual({ label: copy.who.tier, value: "auditor" });
  });

  it("linked: step 1 is done with no button, and setup is complete", () => {
    const v = setup(viewModel(ready({ state: "linked" }), IDLE, when));
    expect(v.complete).toBe(true);
    expect(v.lead).toBe(copy.lead.linked);
    expect(v.connect.done).toBe(true);
    expect(v.connect.button).toBeNull();
    expect(v.connect.doneText).toBe(copy.connect.done);
    expect(v.connect.notes).toEqual([]);
    expect(v.discord.text).toBe(copy.discord.linked);
    expect(v.expiry).toBe(copy.expiry.linked("T1800000000"));
  });

  it("step 2 is shown but disabled while invited, enabled once linked", () => {
    const before = setup(viewModel(ready(), IDLE, when)).data;
    expect(before).toMatchObject({ enabled: false, href: "https://data.example.com/consent", hint: copy.data.locked });
    const after = setup(viewModel(ready({ state: "linked" }), IDLE, when)).data;
    expect(after).toMatchObject({ enabled: true, href: "https://data.example.com/consent", hint: null });
  });

  it("google_data_url null hides step 2 in both states", () => {
    expect(setup(viewModel(ready({ google_data_url: null }), IDLE, when)).data).toBeNull();
    expect(setup(viewModel(ready({ state: "linked", google_data_url: null }), IDLE, when)).data).toBeNull();
  });

  it("the unlink and tickets links are offered only while linked, and only when sent", () => {
    const places = { unlink_url: "https://link.example.com/unlink", tickets_url: "https://agent.example.com/tickets/" };
    for (const state of ["invited", "unlinked"] as const) {
      const v = setup(viewModel(ready({ state, ...places }), IDLE, when));
      expect(v.connect.unlink).toBeNull();
      expect(v.discord.tickets).toBeNull();
    }
    const linked = setup(viewModel(ready({ state: "linked", ...places }), IDLE, when));
    expect(linked.connect.unlink).toEqual({ label: copy.connect.unlink.button, href: places.unlink_url, note: copy.connect.unlink.note });
    expect(linked.discord.tickets).toEqual({ label: copy.discord.tickets.button, href: places.tickets_url, note: copy.discord.tickets.note });
    const bare = setup(viewModel(ready({ state: "linked" }), IDLE, when));
    expect(bare.connect.unlink).toBeNull();
    expect(bare.discord.tickets).toBeNull();
  });

  it("unlinked: no sign-in button, and where to link again", () => {
    const v = setup(viewModel(ready({ state: "unlinked" }), { kind: "failed", failure: "busy" }, when));
    expect(v.complete).toBe(false);
    expect(v.lead).toBe(copy.lead.unlinked);
    expect(v.connect).toMatchObject({ done: false, button: null, account: copy.connect.unlinked, notes: [], shares: null, status: null, statusIsError: false });
    expect(v.discord.text).toBe(copy.discord.unlinked);
    expect(v.expiry).toBe(copy.expiry.linked("T1800000000"));
  });

  it("an ended invitation is its own view, whichever call reported it", () => {
    expect(viewModel({ kind: "failed", failure: "ended" }, IDLE, when)).toEqual({ kind: "ended" });
    expect(viewModel(ready(), { kind: "failed", failure: "ended" }, when)).toEqual({ kind: "ended" });
  });

  it("a session that never loaded is an unreachable view with the reason", () => {
    expect(viewModel({ kind: "failed", failure: "network" }, IDLE, when)).toEqual({ kind: "unreachable", message: copy.failure.network });
    expect(viewModel({ kind: "failed", failure: "unavailable" }, IDLE, when)).toEqual({ kind: "unreachable", message: copy.failure.unavailable });
  });

  it("while the link request is in flight, or the browser is leaving, the button is disabled", () => {
    const pending = setup(viewModel(ready(), { kind: "pending" }, when)).connect;
    expect(pending.button).toEqual({ label: copy.connect.button, disabled: true });
    expect(pending.status).toBe(copy.connect.pending);
    expect(pending.statusIsError).toBe(false);
    const leaving = setup(viewModel(ready(), { kind: "redirecting" }, when)).connect;
    expect(leaving.button?.disabled).toBe(true);
    expect(leaving.status).toBe(copy.connect.redirecting);
  });

  for (const failure of ["busy", "unavailable", "network"] as const) {
    it(`link request failed (${failure}): the message shows and the button works again`, () => {
      const c = setup(viewModel(ready(), { kind: "failed", failure }, when)).connect;
      expect(c.button).toEqual({ label: copy.connect.button, disabled: false });
      expect(c.status).toBe(copy.failure[failure]);
      expect(c.statusIsError).toBe(true);
    });
  }

  it("a link failure is not shown once the account is linked", () => {
    const c = setup(viewModel(ready({ state: "linked" }), { kind: "failed", failure: "busy" }, when)).connect;
    expect(c.status).toBeNull();
  });

  it("formats the expiry in the browser's locale by default", () => {
    const v = setup(viewModel(ready(), IDLE));
    const local = new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" }).format(new Date(1_800_000_000_000));
    expect(v.expiry).toContain(local);
  });
});

describe("folding a session reply into the page's state", () => {
  it("a session replaces whatever was there", () => {
    expect(nextLoad({ kind: "failed", failure: "ended" }, { session: invited })).toEqual({ kind: "ready", session: invited });
  });
  it("an ended invitation replaces a session", () => {
    expect(nextLoad(ready(), { failure: "ended" })).toEqual({ kind: "failed", failure: "ended" });
  });
  it("a passing failure keeps the session already shown", () => {
    const shown = ready();
    expect(nextLoad(shown, { failure: "network" })).toBe(shown);
    expect(nextLoad(shown, { failure: "unavailable" })).toBe(shown);
  });
  it("a failure with nothing shown yet is reported", () => {
    expect(nextLoad({ kind: "loading" }, { failure: "network" })).toEqual({ kind: "failed", failure: "network" });
  });
});
