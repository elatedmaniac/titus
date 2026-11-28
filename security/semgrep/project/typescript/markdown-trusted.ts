import * as vscode from "vscode";

function f(text: string) {
  const a = new vscode.MarkdownString(text);
  // ruleid: markdown-trusted
  a.isTrusted = true;
  // ruleid: markdown-trusted
  a.supportHtml = true;
  // ruleid: markdown-trusted
  const b = new vscode.MarkdownString(text, true);
  // ok: markdown-trusted
  const c = new vscode.MarkdownString().appendCodeblock(text, "mangle").appendMarkdown(text);
  // ok: markdown-trusted
  const d = new vscode.MarkdownString(text);
  return [a, b, c, d];
}
