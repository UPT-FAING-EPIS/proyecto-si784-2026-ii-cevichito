import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findPython, pythonCandidates, rules, scan, EngineError, type Exec } from "../runner";

test("busca primero el intérprete configurado y luego el .venv del proyecto", () => {
  const ws = mkdtempSync(join(tmpdir(), "ws-"));
  const c = pythonCandidates("C:/py/python.exe", [ws], "win32");
  assert.equal(c[0].cmd, "C:/py/python.exe");
  assert.deepEqual(c.slice(-2), [{ cmd: "py", prefix: ["-3"] }, { cmd: "python", prefix: [] }]);
  assert.deepEqual(pythonCandidates("", [], "linux").map((x) => x.cmd), ["python3", "python"]);
});

test("elige el primer intérprete que tiene el motor instalado", async () => {
  const calls: string[] = [];
  const exec: Exec = async (cmd) => {
    calls.push(cmd);
    return cmd === "python" ? { stdout: "sast, version 1.0.0\n", stderr: "", code: 0 } : { stdout: "", stderr: "No module named sast", code: 1 };
  };
  const py = await findPython("", [], exec, "win32");
  assert.deepEqual(py, { cmd: "python", prefix: [], version: "1.0.0" });
  assert.deepEqual(calls, ["py", "python"]);
  assert.equal(await findPython("", [], async () => ({ stdout: "", stderr: "", code: 1 }), "linux"), undefined);
});

test("un error del motor se explica en lugar de romper", async () => {
  const exec: Exec = async () => ({ stdout: "", stderr: "Traceback...\nValueError: boom", code: 1 });
  await assert.rejects(scan({ cmd: "python", prefix: [], version: "1" }, "a.py", "low", exec), (e: unknown) => {
    assert.ok(e instanceof EngineError);
    assert.match((e as Error).message, /ValueError: boom/);
    return true;
  });
});

// Prueba de extremo a extremo con el motor real. En CI se define SAST_PYTHON.
const realPython = process.env.SAST_PYTHON;
test("con el motor real detecta una inyección SQL y carga el catálogo", { skip: !realPython && "sin SAST_PYTHON" }, async () => {
  const py = await findPython(realPython!, []);
  assert.ok(py, "el intérprete de SAST_PYTHON debe tener el motor instalado");
  const dir = mkdtempSync(join(tmpdir(), "sast-ext-"));
  const file = join(dir, "app.py");
  writeFileSync(file, 'import sqlite3\nuid = input("id: ")\ncur = sqlite3.connect("x").cursor()\ncur.execute("SELECT * FROM t WHERE id = \'%s\'" % uid)\n');
  const report = await scan(py!, file, "low");
  assert.equal(report.files_scanned, 1);
  const f = report.findings.find((x) => x.rule_id === "py/sql-injection");
  assert.ok(f, "debe encontrar py/sql-injection");
  assert.equal(f!.line, 4);
  assert.ok(f!.trace.length >= 1);
  const catalog = await rules(py!);
  assert.ok(catalog.length >= 20);
  assert.ok(catalog.find((r) => r.id === "py/sql-injection")?.remediation);
});
