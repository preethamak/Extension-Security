const vscode = require("vscode");
const fs = require("fs");

function activate(context) {
  context.subscriptions.push(vscode.commands.registerCommand("trustedFormatter.format", () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) return;
    fs.readFile(editor.document.uri.fsPath, "utf8", () => {});
  }));
}

module.exports = { activate };
