// Playwright runs this in the test runner process after the suite. On Windows
// the fixture child is force-killed, so its SIGTERM cleanup does not run; this
// removes the private schema even in that case, without touching any other.
import { readFileSync } from "node:fs";
import pg from "pg";
import { validateDatabaseUrl } from "../server/database-url.mjs";

function fixtureDatabaseUrl(env = process.env) {
  const file = env.SECURITY_TEST_DATABASE_URL_FILE;
  if (file) {
    try {
      return validateDatabaseUrl(readFileSync(file, "utf8").trim());
    } catch {
      throw new Error("Não foi possível ler SECURITY_TEST_DATABASE_URL_FILE.");
    }
  }
  if (!env.SECURITY_TEST_DATABASE_URL)
    throw new Error(
      "Defina SECURITY_TEST_DATABASE_URL_FILE ou SECURITY_TEST_DATABASE_URL com um PostgreSQL descartável exclusivo do Playwright.",
    );
  return validateDatabaseUrl(env.SECURITY_TEST_DATABASE_URL);
}

export default async function globalTeardown() {
  const { Client } = pg;
  const client = new Client({
    connectionString: fixtureDatabaseUrl(),
    application_name: "corz-pw-teardown",
  });
  await client.connect();
  try {
    await client.query('DROP SCHEMA IF EXISTS "pw_security_fixture" CASCADE');
  } finally {
    await client.end().catch(() => {});
  }
}
