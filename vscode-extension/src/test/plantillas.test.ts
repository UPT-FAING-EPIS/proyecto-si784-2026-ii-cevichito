import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(__dirname, "..", "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
const frontmatter = (text: string) => {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(text);
  assert.ok(m, "debe empezar con frontmatter YAML");
  return Object.fromEntries(m[1].split(/\r?\n/).filter((l) => /^\w[\w-]*:/.test(l)).map((l) => [l.split(":")[0], l.slice(l.indexOf(":") + 1).trim()]));
};

test("la skill tiene nombre igual a su carpeta y una descripción válida", () => {
  const fm = frontmatter(read("plantillas/skill/SKILL.md"));
  assert.equal(fm.name, "sast-studio"); // VS Code exige que coincida con la carpeta .../skills/sast-studio/
  assert.match(fm.name, /^[a-z0-9-]{1,64}$/);
  assert.ok(fm.description.length > 20 && fm.description.length <= 1024);
});

test("los dos formatos del agente declaran nombre, descripción y la skill", () => {
  const copilot = frontmatter(read("plantillas/agente/tutor-seguridad.agent.md"));
  const claude = frontmatter(read("plantillas/agente/tutor-seguridad.claude.md"));
  for (const fm of [copilot, claude]) {
    assert.ok(fm.name && fm.description);
    assert.match(fm.skills, /sast-studio/);
  }
  // La herramienta de la extensión se referencia como <publisher>.<nombre>/<herramienta>.
  const pkg = JSON.parse(read("package.json"));
  assert.match(copilot.tools, new RegExp(`${pkg.publisher}\.${pkg.name}/${pkg.contributes.languageModelTools[0].name}`));
});
