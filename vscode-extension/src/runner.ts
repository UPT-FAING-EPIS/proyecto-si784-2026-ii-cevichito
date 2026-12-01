/**
 * Ejecuta el motor de SAST Studio (`python -m sast`) en la máquina del usuario.
 * El código nunca sale del equipo: no hay llamadas a la red.
 * No importa `vscode`: se prueba con `node --test` inyectando `exec`.
 */

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Rule, ScanReport } from "./model";

export interface ExecResult {
  stdout: string;
  stderr: string;
  code: number;
}

export type Exec = (cmd: string, args: string[], cwd?: string) => Promise<ExecResult>;

export interface Python {
  cmd: string;
  prefix: string[]; // p. ej. ["-3"] para el lanzador `py` de Windows
  version: string; // versión del motor
}

const ENV = { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" };

export const defaultExec: Exec = (cmd, args, cwd) =>
  new Promise((resolve) => {
    execFile(
      cmd,
      args,
      { cwd, env: ENV, timeout: 300_000, maxBuffer: 64 * 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => {
        const code = err ? (typeof (err as { code?: unknown }).code === "number" ? (err as { code: number }).code : -1) : 0;
        resolve({ stdout: String(stdout), stderr: String(stderr || (err && !stdout ? err.message : "")), code });
      },
    );
  });

/** Candidatos, en orden: el configurado, el .venv del proyecto y los intérpretes del PATH. */
export function pythonCandidates(configured: string, workspaceDirs: string[], platform = process.platform) {
  const out: { cmd: string; prefix: string[] }[] = [];
  if (configured.trim()) out.push({ cmd: configured.trim(), prefix: [] });
  for (const dir of workspaceDirs) {
    for (const venv of [".venv", "venv"]) {
      const p = platform === "win32" ? join(dir, venv, "Scripts", "python.exe") : join(dir, venv, "bin", "python");
      if (existsSync(p)) out.push({ cmd: p, prefix: [] });
    }
  }
  if (platform === "win32") out.push({ cmd: "py", prefix: ["-3"] }, { cmd: "python", prefix: [] });
  else out.push({ cmd: "python3", prefix: [] }, { cmd: "python", prefix: [] });
  return out;
}

/** Primer intérprete con el motor instalado (`python -m sast --version` responde). */
export async function findPython(
  configured: string,
  workspaceDirs: string[],
  exec: Exec = defaultExec,
  platform = process.platform,
): Promise<Python | undefined> {
  for (const c of pythonCandidates(configured, workspaceDirs, platform)) {
    const r = await exec(c.cmd, [...c.prefix, "-m", "sast", "--version"]);
    const m = /version\s+([\w.+-]+)/i.exec(r.stdout);
    if (r.code === 0 && m) return { ...c, version: m[1] };
  }
  return undefined;
}

export class EngineError extends Error {}

function parseJson<T>(r: ExecResult, what: string): T {
  try {
    return JSON.parse(r.stdout) as T;
  } catch {
    const detail = (r.stderr || r.stdout).trim().split("\n").slice(-3).join(" ");
    throw new EngineError(`El motor no devolvió ${what} (código ${r.code}). ${detail}`.trim());
  }
}

export async function scan(py: Python, target: string, minConfidence: string, exec: Exec = defaultExec, cwd?: string) {
  const r = await exec(py.cmd, [...py.prefix, "-m", "sast", "scan", target, "-f", "json", "--min-confidence", minConfidence], cwd);
  return parseJson<ScanReport>(r, "un informe");
}

export async function rules(py: Python, exec: Exec = defaultExec) {
  const r = await exec(py.cmd, [...py.prefix, "-m", "sast", "rules", "--format", "json"]);
  return parseJson<Rule[]>(r, "el catálogo de reglas");
}
