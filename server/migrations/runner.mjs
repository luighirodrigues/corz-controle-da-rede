import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const MIGRATIONS_DIR = fileURLToPath(new URL("./", import.meta.url));

// A versão do lock inclui o schema atual: testes paralelos em schemas distintos
// não se serializam entre si, mas dois executores no mesmo schema sim.
const LOCK_NAMESPACE = "corz:schema_migrations:";

export function listMigrations(dir = MIGRATIONS_DIR) {
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^\d+.*\.sql$/.test(entry.name))
    .map((entry) => entry.name)
    .sort();
}

// Runs every pending file in one transaction on the supplied client. Reused by
// the CLI and by tests/postgres-fixture.mjs so fixtures exercise the same code.
export async function migrateSchema({ client, migrationsDir = MIGRATIONS_DIR } = {}) {
  const files = listMigrations(migrationsDir);
  await client.query("BEGIN");
  try {
    await client.query(
      "SELECT pg_advisory_xact_lock(hashtext($1 || current_schema()))",
      [LOCK_NAMESPACE],
    );
    await client.query(
      "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())",
    );
    const { rows } = await client.query("SELECT name FROM schema_migrations");
    const done = new Set(rows.map((row) => row.name));
    const applied = [];
    for (const name of files) {
      if (done.has(name)) continue;
      await client.query(readFileSync(join(migrationsDir, name), "utf8"));
      await client.query("INSERT INTO schema_migrations(name) VALUES($1)", [name]);
      applied.push(name);
    }
    await client.query("COMMIT");
    return { applied, skipped: files.filter((name) => done.has(name)), files };
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch {}
    throw error;
  }
}

// Used by the future startServer: a reachable database without the current
// migrations must not accept requests.
export async function schemaState(client, { migrationsDir = MIGRATIONS_DIR } = {}) {
  const files = listMigrations(migrationsDir);
  let applied;
  try {
    const { rows } = await client.query("SELECT name FROM schema_migrations");
    applied = rows.map((row) => row.name);
  } catch (error) {
    if (error?.code === "42P01") applied = [];
    else throw error;
  }
  const done = new Set(applied);
  return {
    applied: files.filter((name) => done.has(name)),
    pending: files.filter((name) => !done.has(name)),
  };
}

export async function assertSchemaCurrent(client, options) {
  const { pending } = await schemaState(client, options);
  if (pending.length)
    throw new Error(
      `Banco de dados sem migrações aplicadas (${pending.join(", ")}). Execute npm run db:migrate.`,
    );
}
