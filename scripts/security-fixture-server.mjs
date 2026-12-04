// Isolated synthetic service for Playwright. Never loads .env nor reads the
// panel database: it requires an explicit disposable PostgreSQL URL, creates a
// private schema, applies the application migrations there and drops the schema
// on shutdown.
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import pg from "pg";
import { startServer } from "../server/index.mjs";
import { validateDatabaseUrl } from "../server/database-url.mjs";
import { migrateSchema } from "../server/migrations/runner.mjs";

const { Client } = pg;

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

function urlWithSchema(baseUrl, schema) {
  const url = new URL(baseUrl);
  url.searchParams.set("options", `-c search_path=${schema}`);
  return url.toString();
}

const port = Number(process.env.SECURITY_TEST_PORT ?? 3187);
const baseUrl = fixtureDatabaseUrl();
// A fixed private schema makes the fixture self-healing: a previous run that was
// force-killed (Playwright uses taskkill /F on Windows, so no SIGTERM handler
// runs) is replaced at the next start instead of accumulating schemas.
const schema = "pw_security_fixture";
let admin = null,
  running = null,
  source = null,
  closing = false;

async function close() {
  if (closing) return;
  closing = true;
  await running?.close().catch(() => {});
  if (source) await new Promise((resolve) => source.close(resolve));
  if (admin) {
    await admin
      .query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`)
      .catch(() => {});
    await admin.end().catch(() => {});
  }
}

process.once("SIGINT", close);
process.once("SIGTERM", close);

try {
  admin = new Client({
    connectionString: baseUrl,
    application_name: "corz-pw-admin",
  });
  await admin.connect();
  await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
  await admin.query(`CREATE SCHEMA "${schema}"`);

  const migrator = new Client({
    connectionString: baseUrl,
    options: `-c search_path=${schema}`,
    application_name: "corz-pw-migrate",
  });
  await migrator.connect();
  try {
    await migrateSchema({ client: migrator });
  } finally {
    await migrator.end().catch(() => {});
  }

  // A local simulated resolver: no external service is contacted.
  source = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify(
        req.url.startsWith("/control/status")
          ? { version: "fixture", protection_enabled: true }
          : req.url.startsWith("/control/querylog")
            ? { data: [], oldest: "" }
            : req.url.startsWith("/control/clients")
              ? { clients: [], auto_clients: [] }
              : { user_rules: [] },
      ),
    );
  });
  source.listen(0, "127.0.0.1");
  await new Promise((resolve) => source.once("listening", resolve));

  running = await startServer({
    dev: process.env.SECURITY_TEST_BUILT !== "1",
    config: {
      nodeEnv: "development",
      port,
      host: "127.0.0.1",
      appOrigin: `http://127.0.0.1:${port}`,
      cookieSecure: false,
      mfaKey: randomBytes(32).toString("base64"),
      setupToken: "browser-fixture-install-token",
      databaseUrl: urlWithSchema(baseUrl, schema),
      resolverUrl: `http://127.0.0.1:${source.address().port}`,
      resolverUsername: "fixture",
      resolverPassword: "fixture",
      requestTimeoutMs: 500,
      syncIntervalSeconds: 30,
      retentionDays: 90,
    },
  });
} catch (error) {
  console.error(error.message);
  await close();
  process.exit(1);
}
