"use strict";

const vscode = require("vscode");
const path = require("path");
const { auditSql, summarizeFindings, formatSummaryMarkdown } = require("./analyzer");

const BROWSER_URL = "https://tlf2232003-lgtm.github.io/dev-finance-tools/sql-migration-checker.html";

function isSqlDocument(doc) {
  if (!doc) return false;
  return doc.languageId === "sql" || doc.fileName.toLowerCase().endsWith(".sql");
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("sql-migration-guard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "sqlMigrationGuard.showAuditSummary";

  function inspectDocument(doc) {
    if (!isSqlDocument(doc)) {
      statusBar.hide();
      return [];
    }
    const findings = auditSql(doc.getText(), "auto");
    const diags = findings.map((f) => {
      const lineIdx = Math.max(0, Math.min(f.line - 1, doc.lineCount - 1));
      const range = doc.lineAt(lineIdx).range;
      const sev = f.severity === "critical" ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
      const d = new vscode.Diagnostic(
        range,
        `[${f.ruleId}] ${f.title} — ${f.lockImpact} Fix: ${f.rewriteTip}`,
        sev
      );
      d.source = "SQL Migration Guard";
      d.code = f.ruleId;
      return d;
    });
    diagnostics.set(doc.uri, diags);

    const counts = summarizeFindings(findings);
    if (counts.critical > 0) {
      statusBar.text = `$(error) SQL Guard: ${counts.critical} Critical${counts.high ? `, ${counts.high} High` : ""}`;
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
    } else if (counts.high > 0) {
      statusBar.text = `$(warning) SQL Guard: ${counts.high} High`;
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
    } else if (counts.warn > 0) {
      statusBar.text = `$(info) SQL Guard: ${counts.warn} Warn`;
      statusBar.backgroundColor = undefined;
    } else {
      statusBar.text = "$(check) SQL Guard: Safe";
      statusBar.backgroundColor = undefined;
    }
    statusBar.tooltip = "Click to open SQL Migration Guard Audit Summary";
    statusBar.show();
    return findings;
  }

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) inspectDocument(editor.document);
      else statusBar.hide();
    }),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (vscode.window.activeTextEditor && e.document === vscode.window.activeTextEditor.document) {
        inspectDocument(e.document);
      }
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (isSqlDocument(doc)) inspectDocument(doc);
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      diagnostics.delete(doc.uri);
    }),
    vscode.commands.registerCommand("sqlMigrationGuard.showAuditSummary", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || !isSqlDocument(editor.document)) {
        vscode.window.showInformationMessage("Open a .sql migration file to view its SQL Migration Guard audit summary.");
        return;
      }
      const findings = inspectDocument(editor.document);
      const md = formatSummaryMarkdown(path.basename(editor.document.fileName), findings);
      const doc = await vscode.workspace.openTextDocument({ content: md, language: "markdown" });
      await vscode.window.showTextDocument(doc, { preview: true, viewColumn: vscode.ViewColumn.Beside });
    }),
    vscode.commands.registerCommand("sqlMigrationGuard.openBrowserChecker", async () => {
      await vscode.env.openExternal(vscode.Uri.parse(BROWSER_URL));
    })
  );

  if (vscode.window.activeTextEditor) {
    inspectDocument(vscode.window.activeTextEditor.document);
  }
}

function deactivate() {}

module.exports = { activate, deactivate };
