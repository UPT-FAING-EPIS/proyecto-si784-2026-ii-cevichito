import * as vscode from "vscode";
import { randomBytes } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import {
  activeFindings,
  diagnosticLevel,
  findingRange,
  fixPrompt,
  hoverMarkdown,
  leadingWhitespace,
  lessonHtml,
  ruleDocUrl,
  statusText,
  suppressionLine,
  type Finding,
  type Rule,
} from "./model";
import { EngineError, findPython, rules as loadRules, scan, type Python } from "./runner";

const SOURCE = "SAST Studio";
const INSTALL_HINT =
  'pip install "git+https://github.com/UPT-FAING-EPIS/proyecto-si784-2026-ii-cevichito"';

let diagnostics: vscode.DiagnosticCollection;
let status: vscode.StatusBarItem;
let output: vscode.OutputChannel;
let python: Python | undefined;
let catalog: Map<string, Rule> | undefined;
/** Hallazgos por documento, para el hover y las acciones rápidas. */
const findingsByUri = new Map<string, Finding[]>();
const pending = new Map<string, NodeJS.Timeout>();

function cfg() {
  return vscode.workspace.getConfiguration("sastStudio");
}

function workspaceDirs() {
  return (vscode.workspace.workspaceFolders ?? []).map((f) => f.uri.fsPath);
}

async function engine(interactive: boolean): Promise<Python | undefined> {
  if (python) return python;
  python = await findPython(cfg().get<string>("pythonPath", ""), workspaceDirs());
  if (python) {
    output.appendLine(`Motor SAST Studio ${python.version} con ${[python.cmd, ...python.prefix].join(" ")}`);
    return python;
  }
  if (interactive) {
    const pick = await vscode.window.showErrorMessage(
      "No se encontró el motor de SAST Studio. Instálalo en tu Python o indica el intérprete en «sastStudio.pythonPath».",
      "Copiar comando de instalación",
      "Abrir ajustes",
    );
    if (pick === "Copiar comando de instalación") {
      await vscode.env.clipboard.writeText(INSTALL_HINT);
      vscode.window.showInformationMessage(`Copiado: ${INSTALL_HINT}`);
    } else if (pick === "Abrir ajustes") {
      vscode.commands.executeCommand("workbench.action.openSettings", "sastStudio.pythonPath");
    }
  }
  return undefined;
}

async function ruleCatalog(py: Python): Promise<Map<string, Rule>> {
  if (!catalog) catalog = new Map((await loadRules(py)).map((r) => [r.id, r]));
  return catalog;
}

function docUrl(ruleId: string) {
  return ruleDocUrl(cfg().get<string>("docsBaseUrl", ""), ruleId);
}

function toDiagnostic(doc: vscode.TextDocument | undefined, uri: vscode.Uri, f: Finding, rule: Rule | undefined) {
  const r = findingRange(f, (line) => (doc && line < doc.lineCount ? doc.lineAt(line).text.length : 1000));
  const d = new vscode.Diagnostic(
    new vscode.Range(r.startLine, r.startCol, r.endLine, r.endCol),
    rule ? `${rule.name}: ${f.message}` : f.message,
    diagnosticLevel(f.severity) as vscode.DiagnosticSeverity,
  );
  d.source = SOURCE;
  d.code = { value: f.rule_id, target: vscode.Uri.parse(docUrl(f.rule_id)) };
  if (f.trace?.length) {
    d.relatedInformation = f.trace.map(
      (t) => new vscode.DiagnosticRelatedInformation(new vscode.Location(uri, new vscode.Position(Math.max(0, t.line - 1), 0)), t.description),
    );
  }
  return d;
}

function publish(uri: vscode.Uri, findings: Finding[], rulesById: Map<string, Rule>) {
  const doc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
  findingsByUri.set(uri.toString(), findings);
  diagnostics.set(uri, findings.map((f) => toDiagnostic(doc, uri, f, rulesById.get(f.rule_id))));
}

function refreshStatus() {
  const uri = vscode.window.activeTextEditor?.document.uri.toString();
  const findings = uri ? findingsByUri.get(uri) : undefined;
  if (findings === undefined) {
    status.hide();
    return;
  }
  status.text = statusText(findings);
  status.tooltip = "SAST Studio: hallazgos de este archivo. Clic para abrir Problemas.";
  status.show();
}

/** Escanea el texto actual del documento (aunque no esté guardado) en una copia temporal. */
async function scanDocument(doc: vscode.TextDocument, interactive: boolean) {
  if (doc.uri.scheme !== "file" && doc.uri.scheme !== "untitled") return;
  const py = await engine(interactive);
  if (!py) return;
  const dir = await mkdtemp(join(tmpdir(), "sast-studio-"));
  const name = doc.uri.scheme === "file" ? basename(doc.uri.fsPath) : `sin-titulo.${doc.languageId === "python" ? "py" : "txt"}`;
  const file = join(dir, name);
  try {
    await writeFile(file, doc.getText(), "utf8");
    const report = await scan(py, file, cfg().get<string>("minConfidence", "low"));
    if (report.files_scanned === 0) {
      findingsByUri.delete(doc.uri.toString());
      diagnostics.delete(doc.uri);
      if (interactive) vscode.window.showInformationMessage(`SAST Studio no analiza este tipo de archivo (${name}).`);
      return;
    }
    const rulesById = await ruleCatalog(py);
    const findings = activeFindings(report);
    publish(doc.uri, findings, rulesById);
    if (interactive) {
      vscode.window.showInformationMessage(
        findings.length ? `SAST Studio: ${findings.length} hallazgo(s) en ${name}.` : `SAST Studio: sin hallazgos en ${name}.`,
      );
    }
  } catch (e) {
    reportError(e, interactive);
  } finally {
    refreshStatus();
    await rm(dir, { recursive: true, force: true });
  }
}

async function scanWorkspace() {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (!folders.length) {
    vscode.window.showWarningMessage("Abre una carpeta para escanear el proyecto.");
    return;
  }
  const py = await engine(true);
  if (!py) return;
  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: "SAST Studio: escaneando el proyecto…", cancellable: false },
    async () => {
      let total = 0;
      let files = 0;
      try {
        const rulesById = await ruleCatalog(py);
        for (const folder of folders) {
          const report = await scan(py, folder.uri.fsPath, cfg().get<string>("minConfidence", "low"), undefined, folder.uri.fsPath);
          files += report.files_scanned;
          // Limpia lo anterior de esta carpeta y publica por archivo.
          for (const key of [...findingsByUri.keys()]) {
            const u = vscode.Uri.parse(key);
            if (u.fsPath.startsWith(folder.uri.fsPath)) {
              findingsByUri.delete(key);
              diagnostics.delete(u);
            }
          }
          const byPath = new Map<string, Finding[]>();
          for (const f of activeFindings(report)) byPath.set(f.path, [...(byPath.get(f.path) ?? []), f]);
          for (const [path, list] of byPath) {
            publish(vscode.Uri.joinPath(folder.uri, ...path.split("/")), list, rulesById);
            total += list.length;
          }
        }
        vscode.window.showInformationMessage(`SAST Studio: ${total} hallazgo(s) en ${files} archivo(s) analizados.`, "Ver problemas").then(
          (p) => p && vscode.commands.executeCommand("workbench.actions.view.problems"),
        );
      } catch (e) {
        reportError(e, true);
      } finally {
        refreshStatus();
      }
    },
  );
}

function reportError(e: unknown, interactive: boolean) {
  const msg = e instanceof EngineError ? e.message : `Error inesperado: ${String(e)}`;
  output.appendLine(msg);
  if (interactive) vscode.window.showErrorMessage(`SAST Studio: ${msg}`, "Ver registro").then((p) => p && output.show());
}

function findingAt(uri: vscode.Uri, range: vscode.Range): Finding | undefined {
  return (findingsByUri.get(uri.toString()) ?? []).find((f) => {
    const r = new vscode.Range(f.line - 1, 0, (f.end_line || f.line) - 1, Number.MAX_SAFE_INTEGER);
    return r.intersection(range) !== undefined;
  });
}

async function explain(ruleId?: string, finding?: Finding) {
  const py = await engine(true);
  if (!py) return;
  const rulesById = await ruleCatalog(py);
  if (!ruleId) {
    const pick = await vscode.window.showQuickPick(
      [...rulesById.values()].map((r) => ({ label: r.name, description: r.id, ruleId: r.id })),
      { placeHolder: "¿Qué regla quieres estudiar?" },
    );
    if (!pick) return;
    ruleId = pick.ruleId;
  }
  const rule = rulesById.get(ruleId);
  if (!rule) return;
  const panel = vscode.window.createWebviewPanel("sastStudio.lesson", `Cómo corregir: ${rule.name}`, vscode.ViewColumn.Beside, {
    enableScripts: false,
  });
  panel.webview.html = lessonHtml(rule, finding, randomBytes(16).toString("base64"));
}

async function askAgent(uri: vscode.Uri, finding: Finding) {
  const prompt = fixPrompt(finding, vscode.workspace.asRelativePath(uri));
  try {
    await vscode.commands.executeCommand("workbench.action.chat.open", { query: prompt, isPartialQuery: false });
  } catch {
    await vscode.env.clipboard.writeText(prompt);
    vscode.window.showInformationMessage("No hay chat de IA disponible. Copié la petición para pegarla en tu asistente.");
  }
}

/** Copia la skill y el agente al proyecto, para Copilot (.github) y para Claude (.claude). */
async function installAgent(ctx: vscode.ExtensionContext) {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) {
    vscode.window.showWarningMessage("Abre una carpeta para instalar la skill y el agente.");
    return;
  }
  const tpl = (p: string) => vscode.Uri.joinPath(ctx.extensionUri, "plantillas", p);
  const targets: [string, string][] = [
    ["skill/SKILL.md", ".github/skills/sast-studio/SKILL.md"],
    ["skill/SKILL.md", ".claude/skills/sast-studio/SKILL.md"],
    ["agente/tutor-seguridad.agent.md", ".github/agents/tutor-seguridad.agent.md"],
    ["agente/tutor-seguridad.claude.md", ".claude/agents/tutor-seguridad.md"],
  ];
  const existing: string[] = [];
  for (const [, dest] of targets) {
    try {
      await vscode.workspace.fs.stat(vscode.Uri.joinPath(folder.uri, dest));
      existing.push(dest);
    } catch {
      /* no existe */
    }
  }
  if (existing.length) {
    const ok = await vscode.window.showWarningMessage(
      `Ya existen ${existing.length} archivo(s) de la skill o el agente. ¿Reemplazarlos?`,
      { modal: true },
      "Reemplazar",
    );
    if (ok !== "Reemplazar") return;
  }
  for (const [src, dest] of targets) {
    await vscode.workspace.fs.copy(tpl(src), vscode.Uri.joinPath(folder.uri, dest), { overwrite: true });
  }
  vscode.window.showInformationMessage(
    "Instalados la skill «sast-studio» y el agente «tutor-seguridad» (Copilot y Claude). Úsalos desde el chat: /sast-studio o el agente Tutor de seguridad.",
  );
}

/** Herramienta para los agentes de IA del editor: escanea un archivo o carpeta y devuelve los hallazgos. */
class ScanTool implements vscode.LanguageModelTool<{ path?: string }> {
  async prepareInvocation(options: vscode.LanguageModelToolInvocationPrepareOptions<{ path?: string }>) {
    return { invocationMessage: `Escaneando ${options.input.path || "el archivo activo"} con SAST Studio` };
  }

  async invoke(options: vscode.LanguageModelToolInvocationOptions<{ path?: string }>) {
    const py = await engine(false);
    const text = (s: string) => new vscode.LanguageModelToolResult([new vscode.LanguageModelTextPart(s)]);
    if (!py) return text(`El motor de SAST Studio no está instalado. Instálalo con: ${INSTALL_HINT}`);
    const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    const raw = options.input.path?.trim();
    const target = raw
      ? raw.match(/^([a-zA-Z]:|\/)/) || !folder ? raw : join(folder, raw)
      : vscode.window.activeTextEditor?.document.uri.fsPath;
    if (!target) return text("No hay archivo activo ni ruta para escanear.");
    try {
      const report = await scan(py, target, "low", undefined, folder);
      const rulesById = await ruleCatalog(py);
      const findings = activeFindings(report).map((f) => {
        const r = rulesById.get(f.rule_id);
        return { rule_id: f.rule_id, nombre: r?.name, severidad: f.severity, archivo: f.path, linea: f.line, mensaje: f.message, como_corregir: r?.remediation, recorrido: f.trace };
      });
      return text(JSON.stringify({ archivos_analizados: report.files_scanned, hallazgos: findings.slice(0, 100), total: findings.length }, null, 1));
    } catch (e) {
      return text(`No se pudo escanear: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
}

function schedule(doc: vscode.TextDocument) {
  const key = doc.uri.toString();
  clearTimeout(pending.get(key));
  pending.set(key, setTimeout(() => {
    pending.delete(key);
    scanDocument(doc, false);
  }, 400));
}

export function activate(ctx: vscode.ExtensionContext) {
  diagnostics = vscode.languages.createDiagnosticCollection("sast-studio");
  output = vscode.window.createOutputChannel(SOURCE);
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = "workbench.actions.view.problems";
  ctx.subscriptions.push(diagnostics, output, status);

  ctx.subscriptions.push(
    vscode.commands.registerCommand("sastStudio.scanFile", () => {
      const doc = vscode.window.activeTextEditor?.document;
      if (!doc) return vscode.window.showWarningMessage("Abre un archivo para escanearlo.");
      return scanDocument(doc, true);
    }),
    vscode.commands.registerCommand("sastStudio.scanWorkspace", scanWorkspace),
    vscode.commands.registerCommand("sastStudio.explain", (ruleId?: string, finding?: Finding) => explain(ruleId, finding)),
    vscode.commands.registerCommand("sastStudio.askAgent", askAgent),
    vscode.commands.registerCommand("sastStudio.installAgent", () => installAgent(ctx)),
    vscode.commands.registerCommand("sastStudio.clear", () => {
      diagnostics.clear();
      findingsByUri.clear();
      refreshStatus();
    }),
    vscode.languages.registerHoverProvider({ scheme: "file" }, {
      async provideHover(doc, pos) {
        const f = findingAt(doc.uri, new vscode.Range(pos, pos));
        if (!f || !python) return;
        const rule = (await ruleCatalog(python)).get(f.rule_id);
        if (!rule) return;
        const md = new vscode.MarkdownString(hoverMarkdown(rule, f, docUrl(f.rule_id)));
        md.isTrusted = false;
        return new vscode.Hover(md);
      },
    }),
    vscode.languages.registerCodeActionsProvider({ scheme: "file" }, {
      provideCodeActions(doc, range, context) {
        const actions: vscode.CodeAction[] = [];
        for (const d of context.diagnostics.filter((x) => x.source === SOURCE)) {
          const f = findingAt(doc.uri, d.range);
          if (!f) continue;
          const explainA = new vscode.CodeAction(`SAST Studio: ver cómo corregir ${f.rule_id}`, vscode.CodeActionKind.QuickFix);
          explainA.command = { command: "sastStudio.explain", title: "Ver cómo corregir", arguments: [f.rule_id, f] };
          explainA.diagnostics = [d];
          explainA.isPreferred = true;
          const agentA = new vscode.CodeAction("SAST Studio: pedir al agente que lo corrija", vscode.CodeActionKind.QuickFix);
          agentA.command = { command: "sastStudio.askAgent", title: "Pedir al agente", arguments: [doc.uri, f] };
          agentA.diagnostics = [d];
          const ignore = new vscode.CodeAction(`SAST Studio: ignorar ${f.rule_id} en esta línea`, vscode.CodeActionKind.QuickFix);
          const line = doc.lineAt(Math.max(0, f.line - 1));
          ignore.edit = new vscode.WorkspaceEdit();
          ignore.edit.insert(doc.uri, line.range.start, suppressionLine(doc.languageId, f.rule_id, leadingWhitespace(line.text)));
          ignore.diagnostics = [d];
          actions.push(explainA, agentA, ignore);
        }
        return actions;
      },
    }, { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.workspace.onDidSaveTextDocument((doc) => cfg().get<boolean>("scanOnSave", true) && schedule(doc)),
    vscode.workspace.onDidOpenTextDocument((doc) => cfg().get<boolean>("scanOnOpen", true) && doc.uri.scheme === "file" && schedule(doc)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      findingsByUri.delete(doc.uri.toString());
      diagnostics.delete(doc.uri);
    }),
    vscode.window.onDidChangeActiveTextEditor(refreshStatus),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("sastStudio")) {
        python = undefined;
        catalog = undefined;
      }
    }),
  );

  // Herramienta para agentes (Copilot Chat u otros); el API existe desde VS Code 1.95.
  if (vscode.lm?.registerTool) ctx.subscriptions.push(vscode.lm.registerTool("sast-studio_escanear", new ScanTool()));

  if (cfg().get<boolean>("scanOnOpen", true)) {
    for (const ed of vscode.window.visibleTextEditors) schedule(ed.document);
  }
}

export function deactivate() {
  for (const t of pending.values()) clearTimeout(t);
}
