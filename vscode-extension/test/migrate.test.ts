import { describe, expect, it } from "vitest";
import type { ConfigurationTarget, Uri } from "vscode";
import manifest from "../package.json";
import { DONE_PREFIX, LEGACY_EXTENSION_ID, LEGACY_NOTICE_KEY, LEGACY_SECTION, NOTICE_KEY, SECTION, contributedKeys, folderScopedKeys, migrateSettings, noticeLegacyExtension, type MementoLike, type MigrationHost } from "../src/migrate";

// A settings store shaped like VS Code's: values per scope (1 user, 2 workspace, 3 folder),
// read through inspect() and written through update(), as the migration sees them.
type Store = Map<string, unknown>;
const FIELD = { 1: "globalValue", 2: "workspaceValue", 3: "workspaceFolderValue" } as const;

function memento(seed: Record<string, unknown> = {}): MementoLike & { data: Map<string, unknown> } {
  const data = new Map(Object.entries(seed));
  return {
    data,
    get: <T>(key: string, fallback: T) => (data.has(key) ? (data.get(key) as T) : fallback),
    update: async (key: string, value: unknown) => void data.set(key, value),
  };
}

function world(opts: { settings?: Record<string, unknown>; folders?: string[]; folderKeys?: string[]; hasWorkspace?: boolean; failOn?: (fullKey: string, target: number) => boolean; legacyInstalled?: boolean } = {}) {
  const store: Store = new Map(Object.entries(opts.settings ?? {}));
  const slot = (target: number, uri: Uri | undefined, fullKey: string) => `${target}${target === 3 ? `:${String(uri)}` : ""}|${fullKey}`;
  const writes: string[] = [];
  const logs: string[] = [];
  const notices: string[] = [];
  const host: MigrationHost = {
    keys: contributedKeys(manifest),
    folderKeys: opts.folderKeys ?? folderScopedKeys(manifest),
    getConfiguration: (section, uri) => ({
      inspect: (key) => Object.fromEntries(([1, 2, 3] as const).map((t) => [FIELD[t], store.get(slot(t, uri, `${section}.${key}`))])),
      update: async (key, value, target: ConfigurationTarget) => {
        const full = `${section}.${key}`;
        if (opts.failOn?.(full, target)) throw new Error("settings file is read-only");
        store.set(slot(target, uri, full), value);
        writes.push(slot(target, uri, full));
      },
    }),
    folders: (opts.folders ?? []).map((name) => ({ name, uri: `file:///${name}` as unknown as Uri })),
    hasWorkspace: opts.hasWorkspace ?? true,
    globalState: memento(),
    workspaceState: memento(),
    log: (m) => void logs.push(m),
    notify: (m) => void notices.push(m),
    legacyExtensionInstalled: () => opts.legacyInstalled ?? false,
  };
  return { host, store, writes, logs, notices, global: host.globalState as ReturnType<typeof memento>, workspace: host.workspaceState as ReturnType<typeof memento> };
}

describe("contributedKeys", () => {
  it("reads the setting names from the manifest, which declares none under the legacy name", () => {
    expect(contributedKeys(manifest)).toEqual(expect.arrayContaining(["baseUrl", "theme", "pollSeconds"]));
    expect(contributedKeys(manifest).length).toBe(Object.keys(manifest.contributes.configuration.properties).length);
    expect(contributedKeys(manifest, LEGACY_SECTION)).toEqual([]);
  });
  it("accepts a configuration given as a list, and a manifest without one", () => {
    expect(contributedKeys({ contributes: { configuration: [{ properties: { "titusAgent.a": {} } }, { properties: { "titusAgent.b": {}, "other.c": {} } }] } })).toEqual(["a", "b"]);
    expect(contributedKeys({})).toEqual([]);
    expect(contributedKeys(undefined)).toEqual([]);
  });
});

describe("migrateSettings", () => {
  it("copies each legacy value to the new key at the scope it was set in, and leaves the legacy keys", async () => {
    const w = world({
      folders: ["a", "b"],
      folderKeys: ["logWindow"],
      settings: {
        "1|vulkanAgent.baseUrl": "https://agent.example.com",
        "1|vulkanAgent.theme": "vscode",
        "2|vulkanAgent.pollSeconds": 10,
        "3:file:///b|vulkanAgent.logWindow": "2h",
      },
    });
    expect(await migrateSettings(w.host)).toBe(4);
    expect(w.store.get("1|titusAgent.baseUrl")).toBe("https://agent.example.com");
    expect(w.store.get("1|titusAgent.theme")).toBe("vscode");
    expect(w.store.get("2|titusAgent.pollSeconds")).toBe(10);
    expect(w.store.get("3:file:///b|titusAgent.logWindow")).toBe("2h");
    // Nothing leaks across scopes, and nothing under the legacy name was written or removed.
    expect(w.writes.sort()).toEqual(["1|titusAgent.baseUrl", "1|titusAgent.theme", "2|titusAgent.pollSeconds", "3:file:///b|titusAgent.logWindow"]);
    expect(w.store.get("1|vulkanAgent.baseUrl")).toBe("https://agent.example.com");
    expect(w.store.get("2|vulkanAgent.pollSeconds")).toBe(10);
  });

  it("writes nothing to a folder's settings for a window-scoped setting, which VS Code would refuse", async () => {
    // Every setting in the manifest is window-scoped today, so no folder scope is visited.
    expect(folderScopedKeys(manifest)).toEqual([]);
    expect(folderScopedKeys({ contributes: { configuration: { properties: { "titusAgent.a": { scope: "resource" }, "titusAgent.b": { scope: "window" }, "titusAgent.c": {} } } } })).toEqual(["a"]);
    const w = world({ folders: ["a"], settings: { "3:file:///a|vulkanAgent.logWindow": "2h" } });
    expect(await migrateSettings(w.host)).toBe(0);
    expect(w.writes).toEqual([]);
    expect(w.logs).toEqual([]);
  });

  it("copies falsy values (0, false, empty string) as values", async () => {
    const w = world({ settings: { "1|vulkanAgent.pollSeconds": 0, "1|vulkanAgent.logWindow": "" } });
    expect(await migrateSettings(w.host)).toBe(2);
    expect(w.store.get("1|titusAgent.pollSeconds")).toBe(0);
    expect(w.store.get("1|titusAgent.logWindow")).toBe("");
  });

  it("does not overwrite a value already set under the new key at that scope", async () => {
    const w = world({
      settings: {
        "1|vulkanAgent.theme": "vscode",
        "1|titusAgent.theme": "cyberpunk",
        "2|vulkanAgent.theme": "vscode",
        // A user-scope value under the new key does not stop the workspace-scope copy.
        "1|vulkanAgent.logWindow": "1h",
        "1|titusAgent.logWindow": "3d",
        "2|vulkanAgent.logWindow": "2h",
      },
    });
    expect(await migrateSettings(w.host)).toBe(2);
    expect(w.store.get("1|titusAgent.theme")).toBe("cyberpunk");
    expect(w.store.get("1|titusAgent.logWindow")).toBe("3d");
    expect(w.store.get("2|titusAgent.theme")).toBe("vscode");
    expect(w.store.get("2|titusAgent.logWindow")).toBe("2h");
  });

  it("runs once per scope: a second run copies nothing, even for a legacy value set later", async () => {
    const w = world({ settings: { "1|vulkanAgent.theme": "vscode" } });
    expect(await migrateSettings(w.host)).toBe(1);
    expect(w.global.data.get(`${DONE_PREFIX}.user`)).toBe(true);
    expect(w.workspace.data.get(`${DONE_PREFIX}.workspace`)).toBe(true);
    w.store.delete("1|titusAgent.theme"); // the person reset it; it must not come back
    w.store.set("1|vulkanAgent.logWindow", "2h");
    expect(await migrateSettings(w.host)).toBe(0);
    expect(w.store.has("1|titusAgent.theme")).toBe(false);
    expect(w.store.has("1|titusAgent.logWindow")).toBe(false);
    expect(w.notices).toHaveLength(1);
  });

  it("a workspace not seen before is still migrated after the user scope is done", async () => {
    const w = world({ settings: { "2|vulkanAgent.theme": "vscode" } });
    w.global.data.set(`${DONE_PREFIX}.user`, true);
    expect(await migrateSettings(w.host)).toBe(1);
    expect(w.store.get("2|titusAgent.theme")).toBe("vscode");
  });

  it("visits no workspace scope when no workspace is open", async () => {
    const w = world({ hasWorkspace: false, settings: { "2|vulkanAgent.theme": "vscode" } });
    expect(await migrateSettings(w.host)).toBe(0);
    expect(w.workspace.data.size).toBe(0);
  });

  it("survives a failing update: logs it, copies the rest, and retries that scope next time", async () => {
    let broken = true;
    const w = world({
      settings: { "1|vulkanAgent.theme": "vscode", "2|vulkanAgent.theme": "vscode", "2|vulkanAgent.logWindow": "2h" },
      failOn: (full, target) => broken && target === 2 && full === "titusAgent.theme",
    });
    await expect(migrateSettings(w.host)).resolves.toBe(2);
    expect(w.store.get("1|titusAgent.theme")).toBe("vscode");
    expect(w.store.get("2|titusAgent.logWindow")).toBe("2h");
    expect(w.store.has("2|titusAgent.theme")).toBe(false);
    expect(w.logs.some((l) => l.includes("could not copy vulkanAgent.theme") && l.includes("read-only"))).toBe(true);
    expect(w.global.data.get(`${DONE_PREFIX}.user`)).toBe(true);
    expect(w.workspace.data.has(`${DONE_PREFIX}.workspace`)).toBe(false);
    expect(w.notices).toHaveLength(1);
    broken = false;
    expect(await migrateSettings(w.host)).toBe(1);
    expect(w.store.get("2|titusAgent.theme")).toBe("vscode");
    expect(w.workspace.data.get(`${DONE_PREFIX}.workspace`)).toBe(true);
    expect(w.notices).toHaveLength(1); // said once
  });

  it("never rejects, whatever the host does", async () => {
    const w = world({ settings: { "1|vulkanAgent.theme": "vscode" } });
    w.host.globalState = { get: () => { throw new Error("state unavailable"); }, update: async () => { throw new Error("state unavailable"); } };
    await expect(migrateSettings(w.host)).resolves.toBe(0);
    expect(w.logs.join("\n")).toContain("state unavailable");
    const mute = world({ settings: { "1|vulkanAgent.theme": "vscode" }, failOn: () => true });
    mute.host.log = () => { throw new Error("channel disposed"); };
    await expect(migrateSettings(mute.host)).resolves.toBe(0);
  });

  it("says nothing when there was nothing to migrate, and records the scopes as done", async () => {
    const w = world({ folders: ["a"], folderKeys: ["theme"], settings: { "1|titusAgent.theme": "vscode" } });
    expect(await migrateSettings(w.host)).toBe(0);
    expect(w.notices).toEqual([]);
    expect(w.writes).toEqual([]);
    expect(w.global.data.has(NOTICE_KEY)).toBe(false);
    expect([...w.workspace.data.keys()].sort()).toEqual([`${DONE_PREFIX}.folder:file:///a`, `${DONE_PREFIX}.workspace`]);
  });

  it("tells the person once that settings moved and that sign-in is needed again", async () => {
    const w = world({ settings: { "1|vulkanAgent.theme": "vscode" } });
    await migrateSettings(w.host);
    expect(w.notices).toHaveLength(1);
    expect(w.notices[0]).toMatch(/settings were carried over/);
    expect(w.notices[0]).toMatch(/sign in once again/);
    expect(w.global.data.get(NOTICE_KEY)).toBe(true);
  });
});

describe("noticeLegacyExtension", () => {
  it("advises uninstalling the old extension once, and only when it is installed", async () => {
    const absent = world();
    expect(await noticeLegacyExtension(absent.host)).toBe(false);
    expect(absent.notices).toEqual([]);
    const present = world({ legacyInstalled: true });
    expect(await noticeLegacyExtension(present.host)).toBe(true);
    expect(await noticeLegacyExtension(present.host)).toBe(false);
    expect(present.notices).toHaveLength(1);
    expect(present.notices[0]).toContain(LEGACY_EXTENSION_ID);
    expect(present.global.data.get(LEGACY_NOTICE_KEY)).toBe(true);
  });
  it("does not reject when the lookup throws", async () => {
    const w = world();
    w.host.legacyExtensionInstalled = () => { throw new Error("no extension host"); };
    await expect(noticeLegacyExtension(w.host)).resolves.toBe(false);
  });
});

describe("names", () => {
  it("the new extension id is not the legacy one, and the sections differ", () => {
    expect(`${manifest.publisher}.${manifest.name}`).not.toBe(LEGACY_EXTENSION_ID);
    expect(SECTION).not.toBe(LEGACY_SECTION);
  });
});
