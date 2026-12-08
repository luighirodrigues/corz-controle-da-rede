import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const srcDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "src");

function listJsx(dir) {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) return listJsx(full);
    return /\.(jsx|js)$/.test(name) ? [full] : [];
  });
}

// O navegador compila o atributo pattern como ^(?:valor)$ com a flag v.
// Um valor inválido é ignorado em silêncio (só aparece um erro no console),
// e o campo deixa de validar o formato.
function browserPattern(source) {
  return new RegExp(`^(?:${source})$`, "v");
}

const patterns = listJsx(srcDir).flatMap((file) =>
  [...readFileSync(file, "utf8").matchAll(/\bpattern="([^"]*)"/g)].map((m) => ({
    file: path.relative(srcDir, file),
    source: m[1],
  })),
);

test("todo atributo pattern das telas é uma expressão válida para o navegador (flag v)", () => {
  assert.ok(patterns.length > 0, "nenhum atributo pattern encontrado em src/");
  for (const { file, source } of patterns) {
    assert.doesNotThrow(() => browserPattern(source), `pattern inválido em ${file}: ${source}`);
  }
});

test("o pattern de usuário aceita letras, números, ponto, sublinhado e hífen e recusa o resto", () => {
  const usernamePatterns = patterns.filter((p) => p.source.startsWith("[a-zA-Z0-9"));
  assert.ok(usernamePatterns.length >= 2, "esperado pattern de usuário no login e na tela de usuários");
  for (const { file, source } of usernamePatterns) {
    const re = browserPattern(source);
    for (const ok of ["admin", "nome.sobrenome", "qa_1a2b", "joao-silva"]) {
      assert.ok(re.test(ok), `${file} deveria aceitar ${ok}`);
    }
    for (const bad of ["nome sobrenome", "joão", "a/b", "x@y"]) {
      assert.ok(!re.test(bad), `${file} deveria recusar ${bad}`);
    }
  }
});
