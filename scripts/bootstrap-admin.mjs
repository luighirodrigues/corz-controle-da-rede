import { databaseUrlFromEnv } from "../server/database-url.mjs";
import { createPostgres } from "../server/postgres.mjs";
import { createChallenges } from "../server/auth/challenges.mjs";
import { lockInitialAdmin } from "../server/auth/locks.mjs";
import { createSecurityAudit } from "../server/security-audit.mjs";
import { validateUser } from "../server/auth.mjs";
import { createInterface } from "node:readline/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
export async function bootstrapAdmin(db, { name, username }) {
  const data = validateUser(
    { name, username, role: "admin" },
    { passwordRequired: false },
  );
  const challenges = createChallenges(db),
    audit = createSecurityAudit(db);
  return db.transaction(async (client) => {
    // Same advisory key as the development setup route.
    await lockInitialAdmin(client);
    const {
      rows: [{ n }],
    } = await client.query("SELECT COUNT(*)::int n FROM users");
    if (n) throw new Error("Banco já provisionado; use recuperação operacional.");
    const {
      rows: [row],
    } = await client.query(
      "INSERT INTO users(name,username,password_hash,role,created_at) VALUES($1,$2,'pending','admin',$3) RETURNING *",
      [data.name, data.username, new Date().toISOString()],
    );
    const token = await challenges.issue(
      row,
      "invite",
      null,
      30 * 60000,
      client,
    );
    await audit(
      { ip: "local" },
      "bootstrap.local",
      "success",
      row.id,
      client,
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
    if (
      (!process.env.DATABASE_URL && !process.env.DATABASE_URL_FILE) ||
      !process.stdin.isTTY
    )
      throw new Error(
        "Execute em terminal local privado com DATABASE_URL explícito.",
      );
    const name = await prompt.question("Nome: "),
      username = await prompt.question("Login: ");
    db = createPostgres({ databaseUrl: databaseUrlFromEnv() });
    console.log(
      "Convite (30 min, entrega manual por canal verificado):",
      await bootstrapAdmin(db, { name, username }),
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    await db?.close();
    prompt.close();
  }
}
