/**
 * Lógica pura de la extensión: no importa `vscode`, así se prueba con `node --test`.
 * Traduce la salida JSON de `python -m sast` a lo que la extensión muestra.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface TraceStep {
  line: number;
  description: string;
}

export interface Finding {
  rule_id: string;
  path: string;
  line: number;
  col: number;
  end_line: number;
  end_col: number;
  message: string;
  severity: Severity;
  confidence: "low" | "medium" | "high";
  trace: TraceStep[];
  suppressed: boolean;
}

export interface ScanReport {
  engine_version: string;
  files_scanned: number;
  findings: Finding[];
  file_errors?: { path: string; error: string }[];
}

export interface Rule {
  id: string;
  name: string;
  severity: Severity;
  confidence: string;
  cwe: string[];
  owasp: string[];
  explanation: string;
  remediation: string;
  example_bad?: string | null;
  example_good?: string | null;
  references: string[];
}

/** Nivel de diagnóstico de VS Code: 0 Error, 1 Warning, 2 Information, 3 Hint. */
export function diagnosticLevel(severity: Severity): 0 | 1 | 2 | 3 {
  switch (severity) {
    case "critical":
    case "high":
      return 0;
    case "medium":
      return 1;
    case "low":
      return 2;
    default:
      return 3;
  }
}

export const SEVERITY_ES: Record<Severity, string> = {
  critical: "Crítica",
  high: "Alta",
  medium: "Media",
  low: "Baja",
  info: "Informativa",
};

/** Rango 0-based para VS Code. El motor da líneas 1-based y columnas 0-based. */
export function findingRange(f: Finding, lineLength: (line: number) => number) {
  const startLine = Math.max(0, f.line - 1);
  const endLine = Math.max(startLine, (f.end_line || f.line) - 1);
  const startCol = Math.max(0, f.col || 0);
  // Si el motor no da columna final (o da 0), se subraya hasta el final de la línea.
  let endCol = f.end_col && (endLine > startLine || f.end_col > startCol) ? f.end_col : lineLength(endLine);
  if (endLine === startLine && endCol <= startCol) endCol = Math.max(startCol + 1, lineLength(endLine));
  return { startLine, startCol, endLine, endCol };
}

/** Hallazgos activos (los suprimidos con `# sast: ignore` no se muestran). */
export function activeFindings(report: ScanReport): Finding[] {
  return report.findings.filter((f) => !f.suppressed);
}

/** Página de la regla en la documentación: py/sql-injection -> py-sql-injection.md */
export function ruleDocUrl(base: string, ruleId: string): string {
  return `${base.replace(/\/+$/, "")}/${ruleId.replace(/\//g, "-")}.md`;
}

/** Prefijo de comentario de una línea según el lenguaje del documento. */
export function commentPrefix(languageId: string): string {
  return ["python", "ruby", "shellscript", "yaml", "toml", "dockerfile", "powershell", "perl", "r"].includes(languageId)
    ? "#"
    : "//";
}

/**
 * Línea de supresión que entiende el motor, para insertar encima del hallazgo.
 * El motor acepta la supresión en la misma línea o en la línea de comentario anterior.
 */
export function suppressionLine(languageId: string, ruleId: string, indent: string, reason = "revisado, no aplica"): string {
  return `${indent}${commentPrefix(languageId)} sast: ignore[${ruleId}] reason: ${reason}\n`;
}

/** Sangría inicial de una línea de código. */
export function leadingWhitespace(text: string): string {
  return /^\s*/.exec(text)?.[0] ?? "";
}

const ESC: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ESC[c]);
}

/** `código` entre acentos graves -> <code>, escapando todo lo demás. */
export function inlineCode(s: string): string {
  return escapeHtml(s).replace(/`([^`]+)`/g, "<code>$1</code>");
}

/** Texto en Markdown para el hover (VS Code lo muestra como MarkdownString). */
export function hoverMarkdown(rule: Rule, finding: Finding, docUrl: string): string {
  const lines = [
    `**${rule.name}** · ${SEVERITY_ES[finding.severity]} · \`${rule.id}\``,
    "",
    finding.message,
    "",
    `**Qué ocurre.** ${rule.explanation}`,
    "",
    `**Cómo corregirlo.** ${rule.remediation}`,
  ];
  if (finding.trace?.length) {
    lines.push("", "**Recorrido del dato:**");
    for (const t of finding.trace) lines.push(`- línea ${t.line}: ${t.description}`);
  }
  const refs = [...rule.cwe, ...rule.owasp.map((o) => `OWASP ${o}`)].join(" · ");
  lines.push("", `${refs}${refs ? " · " : ""}[Ver la regla](${docUrl})`);
  return lines.join("\n");
}

/** Página de la lección (webview). Todo el texto se escapa; la CSP solo admite el estilo inline con nonce. */
export function lessonHtml(rule: Rule, finding: Finding | undefined, nonce: string): string {
  const code = (title: string, body: string | null | undefined, kind: string) =>
    body ? `<section class="${kind}"><h3>${title}</h3><pre><code>${escapeHtml(body)}</code></pre></section>` : "";
  const trace = finding?.trace?.length
    ? `<h2>Recorrido del dato</h2><ol>${finding.trace
        .map((t) => `<li><span class="ln">línea ${t.line}</span> ${inlineCode(t.description)}</li>`)
        .join("")}</ol>`
    : "";
  const refs = rule.references
    .map((r) => `<li><a href="${escapeHtml(r)}">${escapeHtml(r.replace(/^https?:\/\//, ""))}</a></li>`)
    .join("");
  return `<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(rule.name)}</title>
<style nonce="${nonce}">
body{font-family:var(--vscode-font-family);color:var(--vscode-foreground);background:var(--vscode-editor-background);line-height:1.55;max-width:760px;padding:8px 20px 32px}
h1{font-size:1.4em;margin-bottom:4px}h2{font-size:1.1em;margin-top:1.6em}h3{font-size:.95em;margin:0 0 6px}
.meta{color:var(--vscode-descriptionForeground);font-size:.9em}
code{font-family:var(--vscode-editor-font-family);background:var(--vscode-textCodeBlock-background);padding:1px 4px;border-radius:3px}
pre{background:var(--vscode-textCodeBlock-background);padding:10px 12px;border-radius:4px;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere}pre code{padding:0;background:none}
.examples{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.bad h3{color:var(--vscode-errorForeground)}.good h3{color:var(--vscode-testing-iconPassed)}
.msg{border-left:3px solid var(--vscode-errorForeground);padding:6px 10px;background:var(--vscode-inputValidation-errorBackground)}
.ln{font-family:var(--vscode-editor-font-family);color:var(--vscode-descriptionForeground)}
a{color:var(--vscode-textLink-foreground)}
</style></head><body>
<h1>${escapeHtml(rule.name)}</h1>
<p class="meta">${escapeHtml(rule.id)} · Severidad ${escapeHtml(SEVERITY_ES[rule.severity].toLowerCase())} · ${escapeHtml(
    [...rule.cwe, ...rule.owasp.map((o) => "OWASP " + o)].join(" · "),
  )}</p>
${finding ? `<p class="msg">${inlineCode(finding.message)}<br><span class="ln">${escapeHtml(finding.path)}:${finding.line}</span></p>` : ""}
<h2>Qué ocurre</h2><p>${inlineCode(rule.explanation)}</p>
<h2>Cómo corregirlo</h2><p>${inlineCode(rule.remediation)}</p>
<div class="examples">${code("Vulnerable", rule.example_bad, "bad")}${code("Corregido", rule.example_good, "good")}</div>
${trace}
${refs ? `<h2>Para saber más</h2><ul>${refs}</ul>` : ""}
</body></html>`;
}

/** Texto que la extensión manda al chat para que el agente corrija un hallazgo. */
export function fixPrompt(finding: Finding, relPath: string): string {
  return `/sast-studio Corrige el hallazgo ${finding.rule_id} de ${relPath}:${finding.line} («${finding.message}»). Explica el cambio y vuelve a escanear el archivo para comprobar que desaparece.`;
}

/** Resumen para la barra de estado. */
export function statusText(findings: Finding[]): string {
  if (findings.length === 0) return "$(shield) SAST: sin hallazgos";
  const serious = findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  return serious
    ? `$(shield) SAST: ${findings.length} (${serious} graves)`
    : `$(shield) SAST: ${findings.length}`;
}
