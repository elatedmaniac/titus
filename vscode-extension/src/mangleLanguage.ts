// Completion, signature help and hover in `.mg` files (src/model/mangleComplete.ts does the
// work). The predicates come from the bot's `GET /api/rules/programs`, fetched once and kept;
// signed out, or with the bot unreachable, the open file's own predicates still complete.

import * as vscode from "vscode";
import { buildIndex, completions, hoverAt, signatureAt, withDocument } from "./model/mangleComplete";
import type { Index } from "./model/mangleComplete";
import type { RulesPrograms } from "./types";

const REFRESH_MS = 5 * 60_000;

export interface MangleSource {
  signedIn(): Promise<boolean>;
  programs(): Promise<RulesPrograms>;
  warn(message: string): void;
}

export function registerMangleLanguage(source: MangleSource): { disposables: vscode.Disposable[]; refresh(): void } {
  let index: Index = new Map();
  let fetched = 0;
  let loading: Promise<void> | undefined;

  const load = (): Promise<void> => {
    loading ??= (async () => {
      try {
        if (await source.signedIn()) index = buildIndex(await source.programs());
      } catch (err) {
        source.warn(`mangle completion: ${err instanceof Error ? err.message : String(err)}`);
      } finally {
        fetched = Date.now();
        loading = undefined;
      }
    })();
    return loading;
  };
  /** The published predicates (waiting only for the first fetch) with the document's own. */
  const indexFor = async (doc: vscode.TextDocument): Promise<Index> => {
    if (!fetched) await load();
    else if (Date.now() - fetched > REFRESH_MS) void load();
    return withDocument(index, doc.getText());
  };

  const selector: vscode.DocumentSelector = { language: "mangle" };
  const disposables = [
    vscode.languages.registerCompletionItemProvider(selector, {
      async provideCompletionItems(doc, position) {
        const found = completions(await indexFor(doc), doc.getText(), doc.offsetAt(position));
        return found.map((s) => {
          const item = new vscode.CompletionItem(s.label, s.kind === "predicate" ? vscode.CompletionItemKind.Function : vscode.CompletionItemKind.Variable);
          item.detail = s.detail;
          if (s.documentation) item.documentation = new vscode.MarkdownString(s.documentation);
          item.insertText = new vscode.SnippetString(s.snippet);
          item.sortText = String(s.rank).padStart(4, "0") + s.label;
          return item;
        });
      },
    }, "(", ","),
    vscode.languages.registerSignatureHelpProvider(selector, {
      async provideSignatureHelp(doc, position) {
        const sig = signatureAt(await indexFor(doc), doc.getText(), doc.offsetAt(position));
        if (!sig) return undefined;
        const info = new vscode.SignatureInformation(sig.label, sig.documentation);
        info.parameters = sig.parameters.map((range, i) => new vscode.ParameterInformation(range, sig.notes[i] || undefined));
        const help = new vscode.SignatureHelp();
        help.signatures = [info];
        help.activeSignature = 0;
        help.activeParameter = sig.active;
        return help;
      },
    }, "(", ","),
    vscode.languages.registerHoverProvider(selector, {
      async provideHover(doc, position) {
        const h = hoverAt(await indexFor(doc), doc.getText(), doc.offsetAt(position));
        if (!h) return undefined;
        const text = new vscode.MarkdownString().appendCodeblock(h.signature, "mangle").appendMarkdown(h.documentation);
        return new vscode.Hover(text, new vscode.Range(doc.positionAt(h.range[0]), doc.positionAt(h.range[1])));
      },
    }),
  ];
  return { disposables, refresh: () => void load() };
}
