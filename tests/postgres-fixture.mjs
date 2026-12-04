import { randomBytes } from "node:crypto";
import pg from "pg";
import { databaseUrlFromEnv, validateDatabaseUrl } from "../server/database-url.mjs";
import { MIGRATIONS_DIR, migrateSchema } from "../server/migrations/runner.mjs";
import { postgresFromPool } from "../server/postgres.mjs";

const { Client, Pool } = pg;

function databaseOf(url) {
  const parsed = new URL(url);
  return {
    host: parsed.hostname.toLowerCase(),
    port: parsed.port || "5432",
    database: decodeURIComponent(parsed.pathname.replace(/^\//, "")),
  };
}

// Explicit TEST_DATABASE_URL only. It never falls back to DATABASE_URL and never
// reads .env; the panel database is rejected even when only the user differs.
export function testDatabaseUrl(env = process.env) {
  if (!env.TEST_DATABASE_URL)
    throw new Error(
      "Defina TEST_DATABASE_URL com um PostgreSQL descartável exclusivo de testes. A fixture não lê .env nem usa DATABASE_URL.",
    );
  const value = validateDatabaseUrl(env.TEST_DATABASE_URL);
  if (env.DATABASE_URL || env.DATABASE_URL_FILE) {
    let panel;
    try {
      panel = databaseUrlFromEnv(env);
    } catch {
      throw new Error(
        "DATABASE_URL/DATABASE_URL_FILE inválida: não é possível garantir que TEST_DATABASE_URL não aponta ao banco do painel.",
      );
    }
    const test = databaseOf(value);
    const current = databaseOf(panel);
    if (
      test.host === current.host &&
      test.port === current.port &&
      test.database === current.database
    )
      throw new Error(
        "TEST_DATABASE_URL aponta ao banco do painel. Use outro host, porta ou banco descartável.",
      );
  }
  return value;
}

// One schema per test, one exclusive search_path per pooled connection, app
// migrations from the repository, and teardown that drops only its own schema.
export async function createTestDatabase(
  t,
  { migrationsDir = MIGRATIONS_DIR, applyMigrations = true } = {},
) {
  const databaseUrl = testDatabaseUrl();
  const schema = `test_${process.pid}_${randomBytes(8).toString("hex")}`;
  const admin = new Client({ connectionString: databaseUrl, application_name: "corz-tests-admin" });
  await admin.connect();
  try {
    await admin.query(`CREATE SCHEMA "${schema}"`);
  } catch (error) {
    await admin.end().catch(() => {});
    throw error;
  }

  const pool = new Pool({
    connectionString: databaseUrl,
    max: 4,
    application_name: "corz-tests",
    options: `-c search_path=${schema}`,
  });
  const db = postgresFromPool(pool);

  if (applyMigrations) {
    const client = await pool.connect();
    try {
      await migrateSchema({ client, migrationsDir });
    } catch (error) {
      client.release();
      await db.close().catch(() => {});
      await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`).catch(() => {});
      await admin.end().catch(() => {});
      throw error;
    }
    client.release();
  }

  let closed;
  const close = async () => {
    if (closed) return closed;
    closed = (async () => {
      await db.close().catch(() => {});
      try {
        await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
      } finally {
        await admin.end().catch(() => {});
      }
    })();
    return closed;
  };
  if (typeof t?.after === "function") t.after(close);
  return { ...db, schema, pool, close };
}
