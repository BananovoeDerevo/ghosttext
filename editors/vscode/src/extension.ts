import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
  TransportKind,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;

export async function activate(_context: vscode.ExtensionContext): Promise<void> {
  const config = vscode.workspace.getConfiguration("ghosttext");
  const command = config.get<string>("path", "ghosttext") || "ghosttext";

  const serverOptions: ServerOptions = {
    command,
    args: ["lsp"],
    transport: TransportKind.stdio,
  };
  const clientOptions: LanguageClientOptions = {
    documentSelector: [{ scheme: "file", pattern: "**/*" }],
  };

  client = new LanguageClient("ghosttext", "GhostText", serverOptions, clientOptions);
  try {
    await client.start();
  } catch {
    void vscode.window.showErrorMessage(
      `GhostText server failed to start (${command} lsp). Install it with: cargo install ghosttext`
    );
  }
}

export function deactivate(): Thenable<void> | undefined {
  return client?.stop();
}
