import { databaseUrlFromEnv } from "../server/database-url.mjs";
import { createPostgres } from "../server/postgres.mjs";
import { createChallenges } from "../server/auth/challenges.mjs";
import { lockAdminMutations } from "../server/auth/locks.mjs";
import { createSecurityAudit } from "../server/security-audit.mjs";
import { normalizeUsername } from "../server/auth.mjs";
import { createInterface } from "node:readline/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
export async function recoverAdmin(db, username, reason) {
  if (typeof reason !== "string" || reason.trim().length < 12)
    throw new Error(
      "Registre motivo e referência de verificação de identidade.",
    );
  const canonical = normalizeUsername(username),
    challenges = createChallenges(db),
    audit = createSecurityAudit(db);
  return db.transaction(async (client) => {
    // Operational recovery removes an active administrator. It is the explicit
    // break-glass path, so it takes the common lock (same order as admin routes)
    // but deliberately continues even when the account is the last admin.
    await lockAdminMutations(client);
    const {
      rows: [row],
    } = await client.query(
      "SELECT * FROM users WHERE lower(username)=$1 AND role='admin' FOR UPDATE",
      [canonical],
    );
    if (!row) throw new Error("Administrador não encontrado.");
    const {
      rows: [updated],
    } = await client.query(
      "UPDATE users SET status='pending',password_hash='recovery-required',mfa_secret=NULL,mfa_step=-1,auth_version=auth_version+1 WHERE id=$1 RETURNING *",
      [row.id],
    );
    for (const table of ["sessions", "auth_challenges", "recovery_codes"])
      await client.query(`DELETE FROM ${table} WHERE user_id=$1`, [row.id]);
    await client.query(
      "INSERT INTO state(key,value) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      [
        `recoveryReason:${row.id}`,
        JSON.stringify({
          at: new Date().toISOString(),
          reason: reason.trim(),
        }),
      ],
    );
    await audit(
      { ip: "local" },
      "recovery.operational",
      "success",
      row.id,
      client,
    );
    return challenges.issue(updated, "invite", null, 30 * 60000, client);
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
    if (
      (!process.env.DATABASE_URL && !process.env.DATABASE_URL_FILE) ||
      !process.stdin.isTTY
    )
      throw new Error(
        "Execute em terminal local privado com DATABASE_URL explícito.",
      );
    const username = await prompt.question(
        "Login do administrador verificado: ",
      ),
      reason = await prompt.question(
        "Motivo/referência de identidade (sem credenciais): ",
      );
    db = createPostgres({ databaseUrl: databaseUrlFromEnv() });
    console.log(
      "Convite limitado (30 min):",
      await recoverAdmin(db, username, reason),
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    await db?.close();
    prompt.close();
  }
}
