import { openDatabase } from "../server/db.mjs";
import { createChallenges } from "../server/auth/challenges.mjs";
import { createSecurityAudit } from "../server/security-audit.mjs";
import { validateUser } from "../server/auth.mjs";
import { createInterface } from "node:readline/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
export function bootstrapAdmin(db, { name, username }) {
  const data = validateUser(
    { name, username, role: "admin" },
    { passwordRequired: false },
  );
  return db.tx(() => {
    if (db.sql.prepare("SELECT COUNT(*) n FROM users").get().n)
      throw new Error("Banco já provisionado; use recuperação operacional.");
    const row = db.sql
      .prepare(
        "INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,'pending','admin',?) RETURNING *",
      )
      .get(data.name, data.username, new Date().toISOString());
    const token = createChallenges(db).issue(row, "invite", null, 30 * 60000);
    createSecurityAudit(db)(
      { ip: "local" },
      "bootstrap.local",
      "success",
      row.id,
    );
    return token;
  });
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  const prompt = createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  let db;
  try {
    if (!process.env.DB_PATH || !process.stdin.isTTY)
      throw new Error(
        "Execute em terminal local privado com DB_PATH explícito.",
      );
    const name = await prompt.question("Nome: "),
      username = await prompt.question("Login: ");
    db = openDatabase(process.env.DB_PATH);
    console.log(
      "Convite (30 min, entrega manual por canal verificado):",
      bootstrapAdmin(db, { name, username }),
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    db?.close();
    prompt.close();
  }
}
