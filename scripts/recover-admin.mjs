import { openDatabase } from "../server/db.mjs";
import { createChallenges } from "../server/auth/challenges.mjs";
import { createSecurityAudit } from "../server/security-audit.mjs";
import { createInterface } from "node:readline/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
export function recoverAdmin(db, username, reason) {
  if (typeof reason !== "string" || reason.trim().length < 12)
    throw new Error(
      "Registre motivo e referência de verificação de identidade.",
    );
  return db.tx(() => {
    const row = db.sql
      .prepare("SELECT * FROM users WHERE username=? AND role='admin'")
      .get(username);
    if (!row) throw new Error("Administrador não encontrado.");
    db.sql
      .prepare(
        "UPDATE users SET status='pending',password_hash='recovery-required',mfa_secret=NULL,mfa_step=-1,auth_version=auth_version+1 WHERE id=?",
      )
      .run(row.id);
    for (const table of ["sessions", "auth_challenges", "recovery_codes"])
      db.sql.prepare(`DELETE FROM ${table} WHERE user_id=?`).run(row.id);
    db.setState(`recoveryReason:${row.id}`, {
      at: new Date().toISOString(),
      reason: reason.trim(),
    });
    createSecurityAudit(db)(
      { ip: "local" },
      "recovery.operational",
      "success",
      row.id,
    );
    return createChallenges(db).issue(
      db.sql.prepare("SELECT * FROM users WHERE id=?").get(row.id),
      "invite",
      null,
      30 * 60000,
    );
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
    const username = await prompt.question(
        "Login do administrador verificado: ",
      ),
      reason = await prompt.question(
        "Motivo/referência de identidade (sem credenciais): ",
      );
    db = openDatabase(process.env.DB_PATH);
    console.log(
      "Convite limitado (30 min):",
      recoverAdmin(db, username, reason),
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    db?.close();
    prompt.close();
  }
}
