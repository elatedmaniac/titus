import { api, ApiError } from "./api";
import type { KeysResponse, PrefsResponse } from "./api";
import { clear, el, notice, when } from "./dom";
import { drawNav, showCounts } from "./nav";
import { tickets } from "./tickets-api";

const body = (id: string) => document.querySelector<HTMLElement>(`#${id} .body`)!;

function fail(what: string, err: unknown): void {
  const msg = err instanceof ApiError ? `${err.status}: ${err.message}` : err instanceof Error ? err.message : String(err);
  notice(`${what}: ${msg}`, true);
}

async function renderAccount(): Promise<void> {
  const host = body("account");
  clear(host);
  const a = await api.account();
  document.getElementById("who")!.textContent = `${a.email} · ${a.tier ?? "no tier"}${a.owner ? " · owner" : ""}`;
  const rows: Array<[string, string]> = [
    ["Email", a.email],
    ["Tier", a.tier ?? "none"],
    ["Discord", a.discord.linked ? `linked${a.discord.name ? ` as ${a.discord.name}` : ""}` : "not linked"],
    ["Access session", `${Math.max(0, Math.round(a.expires_in / 60))} min left`],
  ];
  host.append(el("table", {}, [el("tbody", {}, rows.map(([k, v]) => el("tr", {}, [el("th", {}, [k]), el("td", {}, [v])])))]));
}

async function renderKeys(): Promise<void> {
  const host = body("keys");
  clear(host);
  const data: KeysResponse = await api.keys();
  const held = new Map(data.keys.map((k) => [k.name, k]));
  const table = el("table", {}, [
    el("thead", {}, [el("tr", {}, ["Provider", "Status", "Set", ""].map((h) => el("th", {}, [h])))]),
    el("tbody", {}, data.providers.map((p) => {
      const k = held.get(p.name);
      const status = k ? (k.status === "verified" ? el("span", { class: "ok" }, ["verified"]) : k.status === "invalid" ? el("span", { class: "bad" }, ["refused by the provider; replace it"]) : el("span", { class: "muted" }, ["stored, not verified"])) : el("span", { class: "muted" }, [p.metered ? "none (your own key only)" : p.operator_fallback ? "none (operator fallback in use)" : "none"]);
      const remove = el("button", { class: "danger", type: "button" }, ["Remove"]);
      remove.disabled = !k;
      remove.addEventListener("click", async () => {
        try { await api.clearKey(p.name); notice(`Removed ${p.name}.`); await renderKeys(); } catch (e) { fail("Remove", e); }
      });
      return el("tr", {}, [
        el("td", {}, [el("div", {}, [p.label]), el("div", { class: "muted" }, [p.where])]),
        el("td", {}, [status]),
        el("td", {}, [when(k?.created_ns)]),
        el("td", {}, [remove]),
      ]);
    })),
  ]);
  host.append(table);

  const select = el("select", { name: "name", required: "" }, data.providers.map((p) => el("option", { value: p.name }, [p.label])));
  const value = el("input", { name: "value", type: "password", autocomplete: "off", spellcheck: "false", maxlength: "256", placeholder: "paste the key", required: "" });
  const submit = el("button", { type: "submit" }, ["Store key"]);
  const form = el("form", { class: "row", autocomplete: "off" }, [
    el("label", {}, ["Provider", select]),
    el("label", {}, ["Key (sent once, never shown again)", value]),
    submit,
  ]);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    submit.disabled = true;
    try {
      const r = await api.setKey(select.value, value.value);
      value.value = "";
      notice(r.verified ? `Key for ${r.name} verified and stored.` : r.probe === "budget" ? `Key for ${r.name} stored; the verification budget is spent for now, it will be checked later.` : `Key for ${r.name} stored; the provider could not be reached to verify it.`);
      await renderKeys();
    } catch (e) {
      fail("Store key", e);
    } finally {
      submit.disabled = false;
    }
  });
  host.append(form);
}

function prefInput(kind: string): HTMLInputElement | HTMLSelectElement {
  if (kind.startsWith("choice:")) return el("select", { name: "value", required: "" }, kind.slice(7).split("|").map((c) => el("option", { value: c }, [c])));
  if (kind.startsWith("int:")) {
    const [lo, hi] = kind.slice(4).split("-");
    return el("input", { name: "value", type: "number", min: lo ?? "0", max: hi ?? "9999", required: "" });
  }
  return el("input", { name: "value", type: "text", maxlength: kind === "list" ? "200" : "32", required: "", placeholder: kind === "list" ? "comma separated names" : "" });
}

async function renderPrefs(): Promise<void> {
  const host = body("prefs");
  clear(host);
  const data: PrefsResponse = await api.prefs();
  if (data.prefs.length) {
    host.append(el("table", {}, [el("tbody", {}, data.prefs.map((p) => {
      const remove = el("button", { class: "danger", type: "button" }, ["Clear"]);
      remove.addEventListener("click", async () => {
        try { await api.clearPref(p.key); await renderPrefs(); } catch (e) { fail("Clear", e); }
      });
      return el("tr", {}, [el("th", {}, [p.key]), el("td", {}, [p.rendered.split(": ").slice(1).join(": ")]), el("td", { class: "muted" }, [when(p.stated_at * 1e9)]), el("td", {}, [remove])]);
    }))]));
  } else {
    host.append(el("p", { class: "muted" }, ["No preferences on file."]));
  }
  const keySelect = el("select", { name: "key" }, data.keys.map((k) => el("option", { value: k.key }, [k.key])));
  const about = el("div", { class: "muted" }, [data.keys[0]?.about ?? ""]);
  let input = prefInput(data.keys[0]?.kind ?? "text");
  const valueLabel = el("label", {}, ["Value", input]);
  keySelect.addEventListener("change", () => {
    const k = data.keys.find((x) => x.key === keySelect.value);
    about.textContent = k?.about ?? "";
    const fresh = prefInput(k?.kind ?? "text");
    valueLabel.replaceChild(fresh, input);
    input = fresh;
  });
  const submit = el("button", { type: "submit" }, ["Save"]);
  const form = el("form", { class: "row", autocomplete: "off" }, [el("label", {}, ["Preference", keySelect]), valueLabel, submit]);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try { await api.setPref(keySelect.value, input.value); notice(`Saved ${keySelect.value}.`); await renderPrefs(); } catch (e) { fail("Save", e); }
  });
  host.append(about, form);
}

async function renderApprovals(): Promise<void> {
  const host = body("approvals");
  clear(host);
  const { approvals } = await api.approvals();
  if (!approvals.length) { host.append(el("p", { class: "muted" }, ["Nothing waiting on you."])); return; }
  host.append(el("table", {}, [el("tbody", {}, approvals.map((a) => {
    const yes = el("button", { type: "button" }, ["Approve"]);
    const no = el("button", { class: "quiet", type: "button" }, ["Decline"]);
    for (const [b, ok] of [[yes, true], [no, false]] as const) {
      b.addEventListener("click", async () => { try { await api.decide(a.session, a.id, ok); await renderApprovals(); } catch (e) { fail("Decision", e); } });
    }
    return el("tr", {}, [el("td", {}, [el("div", {}, [a.title]), el("div", { class: "muted" }, [a.detail]), el("div", { class: "muted" }, [`session ${a.session}`])]), el("td", {}, [yes, " ", no])]);
  }))]));
}

async function main(): Promise<void> {
  // The same tabs as the tickets page, with the counts from its one inbox call; a failure
  // (no ticket access, control plane down) leaves the tabs without counts.
  drawNav("settings", "settings");
  void tickets.inbox().then(showCounts, () => undefined);
  for (const [what, fn] of [["Account", renderAccount], ["API keys", renderKeys], ["Preferences", renderPrefs], ["Approvals", renderApprovals]] as const) {
    try { await fn(); } catch (e) { fail(what, e); }
  }
}
void main();
