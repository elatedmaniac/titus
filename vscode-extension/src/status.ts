import * as vscode from "vscode";

export class Status {
  private readonly item: vscode.StatusBarItem;
  private email: string | null = null;
  private busy = false;

  constructor() {
    this.item = vscode.window.createStatusBarItem("titusAgent", vscode.StatusBarAlignment.Left, 50);
    this.item.name = "Titus Agent";
    this.item.command = "titusAgent.signIn";
    this.render();
    this.item.show();
  }

  setIdentity(email: string | null): void {
    this.email = email;
    this.item.command = email ? "titusAgent.askAgent" : "titusAgent.signIn";
    this.render();
  }

  setBusy(busy: boolean): void {
    this.busy = busy;
    this.render();
  }

  private render(): void {
    if (!this.email) {
      this.item.text = "$(sign-in) Titus Agent: sign in";
      this.item.tooltip = "Sign in to the agent (OAuth, in your browser)";
      return;
    }
    this.item.text = `$(account) ${this.email} · ${this.busy ? "$(sync~spin) busy" : "idle"}`;
    this.item.tooltip = "Titus Agent — click to ask the agent";
  }

  dispose(): void {
    this.item.dispose();
  }
}
