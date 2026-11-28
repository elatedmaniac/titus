// One-time carry-over from the extension's previous identity (`elatedmaniac.vulkan-agent`,
// settings under `vulkanAgent.*`). Only settings can move: settings.json is shared between
// extensions, while SecretStorage, globalState and workspaceState are per extension id and
// start empty here, so the sign-in is not carried over and nothing here tries to reach it.
//
// This file is the only place the legacy names appear. It imports nothing from `vscode` at
// run time (types only), so the tests drive it with plain objects.
import type { ConfigurationTarget, Uri } from "vscode";

export const SECTION = "titusAgent";
export const LEGACY_SECTION = "vulkanAgent";
export const LEGACY_EXTENSION_ID = "elatedmaniac.vulkan-agent";

/** Bump the suffix to make every scope run again. */
export const DONE_PREFIX = `${SECTION}.settingsMigration.v1`;
export const NOTICE_KEY = `${DONE_PREFIX}.noticeShown`;
export const LEGACY_NOTICE_KEY = `${SECTION}.legacyExtensionNotice.v1`;

// The numeric values of vscode.ConfigurationTarget, which cannot be imported here.
const TARGET_GLOBAL = 1 as ConfigurationTarget;
const TARGET_WORKSPACE = 2 as ConfigurationTarget;
const TARGET_FOLDER = 3 as ConfigurationTarget;

type ScopeField = "globalValue" | "workspaceValue" | "workspaceFolderValue";
type Inspected = { [K in ScopeField]?: unknown } | undefined;

export interface ConfigLike {
  inspect(key: string): Inspected;
  update(key: string, value: unknown, target: ConfigurationTarget): Thenable<void>;
}
export interface MementoLike {
  get<T>(key: string, fallback: T): T;
  update(key: string, value: unknown): Thenable<void>;
}
export interface MigrationHost {
  /** The keys under SECTION, without the prefix. */
  keys: readonly string[];
  /** Those of `keys` that VS Code lets a workspace folder's settings hold. */
  folderKeys: readonly string[];
  getConfiguration(section: string, scope?: Uri): ConfigLike;
  /** Folders with their own settings file: those of a multi-root workspace, else none. */
  folders: readonly { uri: Uri; name: string }[];
  /** Whether a workspace (folder or .code-workspace) is open. */
  hasWorkspace: boolean;
  globalState: MementoLike;
  workspaceState: MementoLike;
  log(message: string): void;
  notify(message: string): void;
  legacyExtensionInstalled(): boolean;
}

// A setting's `scope` in the manifest decides where it may be written. The default is
// "window", and VS Code refuses to write a window setting to a workspace folder's settings.
const FOLDER_SCOPES = new Set(["resource", "language-overridable", "machine-overridable"]);

function properties(manifest: unknown, section: string): [string, { scope?: unknown }][] {
  const configuration = (manifest as { contributes?: { configuration?: unknown } } | undefined)?.contributes?.configuration;
  const blocks = Array.isArray(configuration) ? configuration : [configuration];
  const prefix = `${section}.`;
  return blocks
    .flatMap((b) => Object.entries((b as { properties?: Record<string, { scope?: unknown }> } | undefined)?.properties ?? {}))
    .filter(([k]) => k.startsWith(prefix))
    .map(([k, v]) => [k.slice(prefix.length), v ?? {}]);
}

/** The setting names this extension contributes, read from its own manifest. */
export function contributedKeys(manifest: unknown, section = SECTION): string[] {
  return properties(manifest, section).map(([k]) => k);
}

/** Those a workspace folder's settings may hold (none while every setting is window-scoped). */
export function folderScopedKeys(manifest: unknown, section = SECTION): string[] {
  return properties(manifest, section).filter(([, v]) => FOLDER_SCOPES.has(String(v.scope))).map(([k]) => k);
}

interface Scope {
  field: ScopeField;
  target: ConfigurationTarget;
  state: MementoLike;
  doneKey: string;
  label: string;
  keys: readonly string[];
  uri?: Uri;
}

/** Copies what one scope holds under the legacy names; returns [copied, failed]. */
async function copyScope(host: MigrationHost, scope: Scope): Promise<[number, number]> {
  let copied = 0;
  let failed = 0;
  for (const key of scope.keys) {
    try {
      // Read again for each key: an earlier write may have changed what this scope holds.
      const legacy = host.getConfiguration(LEGACY_SECTION, scope.uri).inspect(key)?.[scope.field];
      if (legacy === undefined) continue;
      const current = host.getConfiguration(SECTION, scope.uri);
      if (current.inspect(key)?.[scope.field] !== undefined) continue;
      await current.update(key, legacy, scope.target);
      copied += 1;
      host.log(`settings migration: copied ${LEGACY_SECTION}.${key} to ${SECTION}.${key} (${scope.label})`);
    } catch (err) {
      failed += 1;
      host.log(`settings migration: could not copy ${LEGACY_SECTION}.${key} (${scope.label}): ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return [copied, failed];
}

/**
 * Copies each legacy setting to its new name at the scope it was set in (user, workspace,
 * and, for settings a folder may hold, each folder of a multi-root workspace) unless the new
 * name already has a value there. The legacy keys stay.
 * A scope that finished without a failed write is recorded and not visited again; one with
 * a failed write is retried at the next activation. Never rejects.
 */
export async function migrateSettings(host: MigrationHost): Promise<number> {
  let total = 0;
  try {
    const scopes: Scope[] = [{ field: "globalValue", target: TARGET_GLOBAL, state: host.globalState, doneKey: `${DONE_PREFIX}.user`, label: "user settings", keys: host.keys }];
    if (host.hasWorkspace) {
      scopes.push({ field: "workspaceValue", target: TARGET_WORKSPACE, state: host.workspaceState, doneKey: `${DONE_PREFIX}.workspace`, label: "workspace settings", keys: host.keys });
      for (const f of host.folderKeys.length ? host.folders : []) {
        scopes.push({ field: "workspaceFolderValue", target: TARGET_FOLDER, state: host.workspaceState, doneKey: `${DONE_PREFIX}.folder:${f.uri.toString()}`, label: `folder ${f.name}`, keys: host.folderKeys, uri: f.uri });
      }
    }
    for (const scope of scopes) {
      if (scope.state.get<boolean>(scope.doneKey, false)) continue;
      const [copied, failed] = await copyScope(host, scope);
      total += copied;
      if (failed === 0) {
        try {
          await scope.state.update(scope.doneKey, true);
        } catch (err) {
          host.log(`settings migration: could not record ${scope.label} as done: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
    if (total > 0 && !host.globalState.get<boolean>(NOTICE_KEY, false)) {
      host.notify(`Titus Agent: your ${LEGACY_SECTION}.* settings were carried over to ${SECTION}.*. The sign-in could not be carried over: sign in once again.`);
      await host.globalState.update(NOTICE_KEY, true);
    }
  } catch (err) {
    try {
      host.log(`settings migration: ${err instanceof Error ? err.message : String(err)}`);
    } catch {
      /* nothing left to report to */
    }
  }
  return total;
}

/** Says once that the extension under its previous id is still installed. Never rejects. */
export async function noticeLegacyExtension(host: Pick<MigrationHost, "globalState" | "legacyExtensionInstalled" | "notify" | "log">): Promise<boolean> {
  try {
    if (!host.legacyExtensionInstalled() || host.globalState.get<boolean>(LEGACY_NOTICE_KEY, false)) return false;
    host.notify(`Titus Agent: the previous extension (${LEGACY_EXTENSION_ID}) is still installed and shows its own copy of these views. Uninstall it from the Extensions view.`);
    await host.globalState.update(LEGACY_NOTICE_KEY, true);
    return true;
  } catch (err) {
    try {
      host.log(`legacy extension notice: ${err instanceof Error ? err.message : String(err)}`);
    } catch {
      /* nothing left to report to */
    }
    return false;
  }
}
