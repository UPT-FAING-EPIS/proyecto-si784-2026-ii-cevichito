import { test } from "node:test";
import assert from "node:assert/strict";
import {
  activeFindings,
  commentPrefix,
  diagnosticLevel,
  escapeHtml,
  findingRange,
  fixPrompt,
  hoverMarkdown,
  inlineCode,
  lessonHtml,
  ruleDocUrl,
  statusText,
  suppressionLine,
  type Finding,
  type Rule,
} from "../model";

const F: Finding = {
  rule_id: "py/sql-injection",
  path: "app.py",
  line: 11,
  col: 4,
  end_line: 11,
  end_col: 25,
  message: "Una entrada no confiable (`input()`) llega a una consulta SQL.",
  severity: "critical",
  confidence: "high",
  trace: [{ line: 6, description: "Entrada por consola: `input()`" }],
  suppressed: false,
};

const R: Rule = {
  id: "py/sql-injection",
  name: "Inyección SQL",
  severity: "critical",
  confidence: "high",
  cwe: ["CWE-89"],
  owasp: ["A03:2021"],
  explanation: "La consulta se construye pegando texto del usuario.",
  remediation: "Usa consultas parametrizadas con `?`.",
  example_bad: 'cur.execute("SELECT * FROM t WHERE id = " + uid)',
  example_good: 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))',
  references: ["https://owasp.org/www-community/attacks/SQL_Injection"],
};

test("la severidad se traduce a niveles de diagnóstico de VS Code", () => {
  assert.equal(diagnosticLevel("critical"), 0);
  assert.equal(diagnosticLevel("high"), 0);
  assert.equal(diagnosticLevel("medium"), 1);
  assert.equal(diagnosticLevel("low"), 2);
  assert.equal(diagnosticLevel("info"), 3);
});

test("el rango pasa de líneas 1-based a 0-based y respeta las columnas", () => {
  assert.deepEqual(findingRange(F, () => 40), { startLine: 10, startCol: 4, endLine: 10, endCol: 25 });
});

test("sin columna final se subraya hasta el final de la línea", () => {
  const r = findingRange({ ...F, col: 0, end_col: 0 }, () => 33);
  assert.deepEqual(r, { startLine: 10, startCol: 0, endLine: 10, endCol: 33 });
});

test("los hallazgos suprimidos no se muestran", () => {
  const report = { engine_version: "1.0.0", files_scanned: 1, findings: [F, { ...F, line: 20, suppressed: true }] };
  assert.deepEqual(activeFindings(report).map((f) => f.line), [11]);
});

test("el enlace de la regla apunta a su página de documentación", () => {
  assert.equal(ruleDocUrl("https://x.test/docs/rules/", "py/sql-injection"), "https://x.test/docs/rules/py-sql-injection.md");
});

test("la supresión usa el comentario del lenguaje y la sintaxis del motor", () => {
  assert.equal(commentPrefix("python"), "#");
  assert.equal(commentPrefix("javascript"), "//");
  assert.equal(suppressionLine("python", "py/weak-hash", "    "), "    # sast: ignore[py/weak-hash] reason: revisado, no aplica\n");
});

test("el HTML de la lección escapa todo lo que viene del código", () => {
  const evil = { ...F, message: '<img src=x onerror="alert(1)">' };
  const html = lessonHtml({ ...R, example_bad: "<script>alert(1)</script>" }, evil, "abc");
  assert.ok(!html.includes("<img src=x"));
  assert.ok(!html.includes("<script>alert"));
  assert.ok(html.includes("&lt;script&gt;"));
  assert.ok(html.includes("default-src 'none'"));
  assert.ok(html.includes("Inyección SQL") && html.includes("Corregido") && html.includes("línea 6"));
});

test("los acentos graves se muestran como código sin abrir la puerta a HTML", () => {
  assert.equal(inlineCode("usa `?` y no <b>"), "usa <code>?</code> y no &lt;b&gt;");
  assert.equal(escapeHtml(`"'&`), "&quot;&#39;&amp;");
});

test("el hover explica qué ocurre, cómo corregirlo y el recorrido", () => {
  const md = hoverMarkdown(R, F, "https://x.test/r.md");
  assert.match(md, /\*\*Inyección SQL\*\* · Crítica/);
  assert.match(md, /Cómo corregirlo/);
  assert.match(md, /línea 6/);
  assert.match(md, /\[Ver la regla\]\(https:\/\/x\.test\/r\.md\)/);
});

test("la petición al agente usa la skill y pide comprobar con un nuevo escaneo", () => {
  const p = fixPrompt(F, "src/app.py");
  assert.match(p, /^\/sast-studio /);
  assert.match(p, /py\/sql-injection de src\/app\.py:11/);
  assert.match(p, /vuelve a escanear/);
});

test("la barra de estado resume los hallazgos graves", () => {
  assert.equal(statusText([]), "$(shield) SAST: sin hallazgos");
  assert.equal(statusText([F, { ...F, severity: "low" }]), "$(shield) SAST: 2 (1 graves)");
  assert.equal(statusText([{ ...F, severity: "medium" }]), "$(shield) SAST: 1");
});
