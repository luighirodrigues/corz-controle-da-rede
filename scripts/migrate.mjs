import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { databaseUrlFromEnv, pgConnectionConfig } from "../server/database-url.mjs";
import { migrateSchema, MIGRATIONS_DIR } from "../server/migrations/runner.mjs";

const { Client } = pg;

function redact(message, databaseUrl) {
  const text = String(message ?? "Falha na migração.");
  return databaseUrl ? text.split(databaseUrl).join("[DATABASE_URL]") : text;
}

export async function runMigration({
  databaseUrl,
  env = process.env,
  migrationsDir = MIGRATIONS_DIR,
} = {}) {
  const value = databaseUrl ?? databaseUrlFromEnv(env);
  const client = new Client(
    pgConnectionConfig(value, {
      applicationName: "corz-migrate",
      plaintextHost: env.DATABASE_PLAINTEXT_HOST ?? "",
    }),
  );
  try {
    await client.connect();
    return await migrateSchema({ client, migrationsDir });
  } finally {
    await client.end().catch(() => {});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  let databaseUrl;
  try {
    databaseUrl = databaseUrlFromEnv(process.env);
    const { applied } = await runMigration({ databaseUrl });
    if (applied.length) console.log(`Migrações aplicadas: ${applied.join(", ")}.`);
    else console.log("Nenhuma migração pendente.");
  } catch (error) {
    console.error(`Falha ao migrar: ${redact(error.message, databaseUrl)}`);
    process.exitCode = 1;
  }
}
