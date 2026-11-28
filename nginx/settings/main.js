"use strict";
(() => {
  // src/api.ts
  var ApiError = class extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  };
  var WRITE_HEADERS = { "content-type": "application/json", "x-requested-with": "titus-settings" };
  async function call(method, path, body2) {
    const r = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body2 === void 0 ? { accept: "application/json", "x-requested-with": "titus-settings" } : { accept: "application/json", ...WRITE_HEADERS },
      body: body2 === void 0 ? void 0 : JSON.stringify(body2)
    });
    const text = await r.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
    }
    if (!r.ok) throw new ApiError(r.status, String(data["error"] ?? text.slice(0, 120) ?? `HTTP ${r.status}`));
    return data;
  }
  var api = {
    account: () => call("GET", "/api/account"),
    keys: () => call("GET", "/api/keys"),
    setKey: (name, value) => call("POST", "/api/keys", { name, value }),
    clearKey: (name) => call("DELETE", `/api/keys/${encodeURIComponent(name)}`),
    prefs: () => call("GET", "/api/prefs"),
    setPref: (key, value) => call("POST", "/api/prefs", { key, value }),
    clearPref: (key) => call("DELETE", `/api/prefs/${encodeURIComponent(key)}`),
    approvals: () => call("GET", "/api/approvals"),
    decide: (session, id, approve) => call("POST", `/api/sessions/${encodeURIComponent(session)}/approvals/${encodeURIComponent(id)}`, { approve })
  };

  // src/dom.ts
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
    for (const c of children) node.append(typeof c === "string" ? document.createTextNode(c) : c);
    return node;
  }
  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }
  function when(ns) {
    if (!ns) return "";
    return new Date(ns / 1e6).toISOString().slice(0, 10);
  }
  var timer;
  function notice(text, bad = false) {
    const n = document.getElementById("notice");
    if (!n) return;
    n.textContent = text;
    n.className = "show" + (bad ? " bad" : "");
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      n.className = "";
    }, 6e3);
  }

  // src/ticket-format.ts
  var ANALYSIS_LIMIT = 1024 ** 3;
  function tabLabel(name, waiting) {
    return waiting > 0 ? `${name} (${waiting})` : name;
  }

  // src/nav.ts
  var TABS = [
    { section: "inbox", label: "Inbox", route: "#/" },
    { section: "goals", label: "Goals", route: "#/goals" },
    { section: "approvals", label: "Approvals", route: "#/approvals" },
    { section: "tickets", label: "Tickets", route: "#/tickets" },
    { section: "settings", label: "Settings", route: null }
  ];
  function inboxCounts(data) {
    return {
      inbox: data.questions.length + data.proposals.length + data.blocked.length,
      goals: (data.goals ?? []).filter((g) => g.waiting ?? true).length,
      approvals: data.approvals.length
    };
  }
  function tabs(page, current, counts = {}) {
    return TABS.map((t) => ({
      section: t.section,
      label: tabLabel(t.label, counts[t.section] ?? 0),
      href: t.route === null ? "/settings/" : page === "tickets" ? t.route : `/tickets/${t.route}`,
      current: t.section === current
    }));
  }
  var drawn = null;
  function drawNav(page, current, counts) {
    const nav = document.getElementById("sections");
    if (!nav) return;
    drawn = { page, current, counts: counts ?? drawn?.counts ?? {} };
    nav.setAttribute("aria-label", "Sections");
    for (const t of tabs(page, current, drawn.counts)) {
      let a = nav.querySelector(`a[data-section="${t.section}"]`);
      if (!a) nav.append(a = el("a", { href: t.href, "data-section": t.section }));
      if (a.textContent !== t.label) a.textContent = t.label;
      if (t.current) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
  }
  function showCounts(data) {
    if (drawn) drawNav(drawn.page, drawn.current, inboxCounts(data));
  }

  // src/tickets-api.ts
  var ref = (r) => encodeURIComponent(r);
  var tickets = {
    list: (status, q, limit, offset) => {
      const params = new URLSearchParams({ status, limit: String(limit), offset: String(offset) });
      if (q) params.set("q", q);
      return call("GET", `/api/tickets?${params.toString()}`);
    },
    get: (r) => call("GET", `/api/tickets/${ref(r)}`),
    newer: (r, after) => call("GET", `/api/tickets/${ref(r)}/events?after=${after}&limit=200`),
    older: (r, before) => call("GET", `/api/tickets/${ref(r)}/events?before=${before}&limit=40`),
    turn: (r, rid) => call("GET", `/api/tickets/${ref(r)}/turns/${encodeURIComponent(rid)}`),
    inbox: () => call("GET", "/api/inbox"),
    answer: (r, body2) => call("POST", `/api/tickets/${ref(r)}/answers`, body2),
    openUpload: (r, name, size, declared) => call("POST", `/api/tickets/${ref(r)}/uploads`, { name, size, ...declared ? { declared } : {} }),
    registerFile: (r, upload) => call("POST", `/api/tickets/${ref(r)}/files`, { upload }),
    file: (r, sha) => call("GET", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}`),
    // The POST starts triage and records finished work; the GET only reads (no cross-site effect).
    triage: (r, sha) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/triage`, {}),
    usage: () => call("GET", "/api/uploads/usage"),
    extract: (r, sha, member) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/members`, { member }),
    analyze: (r, sha) => call("POST", `/api/tickets/${ref(r)}/files/${encodeURIComponent(sha)}/analysis`, {}),
    feedback: (r, body2) => call("POST", `/api/tickets/${ref(r)}/feedback`, body2),
    comment: (r, body2) => call("POST", `/api/tickets/${ref(r)}/comments`, body2),
    approvePlan: (r) => call("POST", `/api/tickets/${ref(r)}/goal/approve`, {}),
    close: (r, reason) => call("POST", `/api/tickets/${ref(r)}/close`, reason ? { reason } : {}),
    reopen: (r, reason) => call("POST", `/api/tickets/${ref(r)}/reopen`, { reason })
  };

  // src/main.ts
  var body = (id) => document.querySelector(`#${id} .body`);
  function fail(what, err) {
    const msg = err instanceof ApiError ? `${err.status}: ${err.message}` : err instanceof Error ? err.message : String(err);
    notice(`${what}: ${msg}`, true);
  }
  async function renderAccount() {
    const host = body("account");
    clear(host);
    const a = await api.account();
    document.getElementById("who").textContent = `${a.email} \xB7 ${a.tier ?? "no tier"}${a.owner ? " \xB7 owner" : ""}`;
    const rows = [
      ["Email", a.email],
      ["Tier", a.tier ?? "none"],
      ["Discord", a.discord.linked ? `linked${a.discord.name ? ` as ${a.discord.name}` : ""}` : "not linked"],
      ["Access session", `${Math.max(0, Math.round(a.expires_in / 60))} min left`]
    ];
    host.append(el("table", {}, [el("tbody", {}, rows.map(([k, v]) => el("tr", {}, [el("th", {}, [k]), el("td", {}, [v])])))]));
  }
  async function renderKeys() {
    const host = body("keys");
    clear(host);
    const data = await api.keys();
    const held = new Map(data.keys.map((k) => [k.name, k]));
    const table = el("table", {}, [
      el("thead", {}, [el("tr", {}, ["Provider", "Status", "Set", ""].map((h) => el("th", {}, [h])))]),
      el("tbody", {}, data.providers.map((p) => {
        const k = held.get(p.name);
        const status = k ? k.status === "verified" ? el("span", { class: "ok" }, ["verified"]) : k.status === "invalid" ? el("span", { class: "bad" }, ["refused by the provider; replace it"]) : el("span", { class: "muted" }, ["stored, not verified"]) : el("span", { class: "muted" }, [p.metered ? "none (your own key only)" : p.operator_fallback ? "none (operator fallback in use)" : "none"]);
        const remove = el("button", { class: "danger", type: "button" }, ["Remove"]);
        remove.disabled = !k;
        remove.addEventListener("click", async () => {
          try {
            await api.clearKey(p.name);
            notice(`Removed ${p.name}.`);
            await renderKeys();
          } catch (e) {
            fail("Remove", e);
          }
        });
        return el("tr", {}, [
          el("td", {}, [el("div", {}, [p.label]), el("div", { class: "muted" }, [p.where])]),
          el("td", {}, [status]),
          el("td", {}, [when(k?.created_ns)]),
          el("td", {}, [remove])
        ]);
      }))
    ]);
    host.append(table);
    const select = el("select", { name: "name", required: "" }, data.providers.map((p) => el("option", { value: p.name }, [p.label])));
    const value = el("input", { name: "value", type: "password", autocomplete: "off", spellcheck: "false", maxlength: "256", placeholder: "paste the key", required: "" });
    const submit = el("button", { type: "submit" }, ["Store key"]);
    const form = el("form", { class: "row", autocomplete: "off" }, [
      el("label", {}, ["Provider", select]),
      el("label", {}, ["Key (sent once, never shown again)", value]),
      submit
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
  function prefInput(kind) {
    if (kind.startsWith("choice:")) return el("select", { name: "value", required: "" }, kind.slice(7).split("|").map((c) => el("option", { value: c }, [c])));
    if (kind.startsWith("int:")) {
      const [lo, hi] = kind.slice(4).split("-");
      return el("input", { name: "value", type: "number", min: lo ?? "0", max: hi ?? "9999", required: "" });
    }
    return el("input", { name: "value", type: "text", maxlength: kind === "list" ? "200" : "32", required: "", placeholder: kind === "list" ? "comma separated names" : "" });
  }
  async function renderPrefs() {
    const host = body("prefs");
    clear(host);
    const data = await api.prefs();
    if (data.prefs.length) {
      host.append(el("table", {}, [el("tbody", {}, data.prefs.map((p) => {
        const remove = el("button", { class: "danger", type: "button" }, ["Clear"]);
        remove.addEventListener("click", async () => {
          try {
            await api.clearPref(p.key);
            await renderPrefs();
          } catch (e) {
            fail("Clear", e);
          }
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
      try {
        await api.setPref(keySelect.value, input.value);
        notice(`Saved ${keySelect.value}.`);
        await renderPrefs();
      } catch (e) {
        fail("Save", e);
      }
    });
    host.append(about, form);
  }
  async function renderApprovals() {
    const host = body("approvals");
    clear(host);
    const { approvals } = await api.approvals();
    if (!approvals.length) {
      host.append(el("p", { class: "muted" }, ["Nothing waiting on you."]));
      return;
    }
    host.append(el("table", {}, [el("tbody", {}, approvals.map((a) => {
      const yes = el("button", { type: "button" }, ["Approve"]);
      const no = el("button", { class: "quiet", type: "button" }, ["Decline"]);
      for (const [b, ok] of [[yes, true], [no, false]]) {
        b.addEventListener("click", async () => {
          try {
            await api.decide(a.session, a.id, ok);
            await renderApprovals();
          } catch (e) {
            fail("Decision", e);
          }
        });
      }
      return el("tr", {}, [el("td", {}, [el("div", {}, [a.title]), el("div", { class: "muted" }, [a.detail]), el("div", { class: "muted" }, [`session ${a.session}`])]), el("td", {}, [yes, " ", no])]);
    }))]));
  }
  async function main() {
    drawNav("settings", "settings");
    void tickets.inbox().then(showCounts, () => void 0);
    for (const [what, fn] of [["Account", renderAccount], ["API keys", renderKeys], ["Preferences", renderPrefs], ["Approvals", renderApprovals]]) {
      try {
        await fn();
      } catch (e) {
        fail(what, e);
      }
    }
  }
  void main();
})();
