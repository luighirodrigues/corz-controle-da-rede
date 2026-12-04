import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import pg from "pg";
import { createTestDatabase, testDatabaseUrl } from "./postgres-fixture.mjs";
import { USERNAME_UNIQUE_INDEX } from "../server/postgres.mjs";
import {
  MIGRATIONS_DIR,
  assertSchemaCurrent,
  listMigrations,
  migrateSchema,
  schemaState,
} from "../server/migrations/runner.mjs";

const TABLES = [
  "users",
  "sessions",
  "auth_challenges",
  "recovery_codes",
  "auth_limits",
  "security_audit",
  "queries",
  "state",
  "sync_staging",
  "audit",
  "managed_rules",
];

test("001-initial creates the base schema with identity, jsonb and restrictions", async (t) => {
  const db = await createTestDatabase(t);
  const tables = await db.query(
    "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() ORDER BY table_name",
  );
  const names = tables.rows.map((row) => row.table_name);
  for (const table of [...TABLES, "schema_migrations"]) assert.ok(names.includes(table), table);

  const first = await db.query(
    "INSERT INTO users(name, username, password_hash, role, created_at) VALUES('Admin','Admin','hash','admin', now()::text) RETURNING id",
  );
  assert.equal(first.rows[0].id, 1);
  const explicit = await db.query(
    "INSERT INTO users(id, name, username, password_hash, role, created_at) VALUES(10,'Outro','outro','hash','viewer', now()::text) RETURNING id",
  );
  assert.equal(explicit.rows[0].id, 10);

  await assert.rejects(
    db.query(
      "INSERT INTO users(name, username, password_hash, role, created_at) VALUES('Dup','admin','hash','viewer', now()::text)",
    ),
    (error) => error.code === "23505" && error.constraint === USERNAME_UNIQUE_INDEX,
  );

  await db.query("INSERT INTO state(key, value) VALUES($1, $2)", [
    "clientAliases",
    JSON.stringify({ "10.0.0.1": "Notebook" }),
  ]);
  const state = await db.query("SELECT value FROM state WHERE key = $1", ["clientAliases"]);
  assert.deepEqual(state.rows[0].value, { "10.0.0.1": "Notebook" });

  await db.query("INSERT INTO sync_staging(payload) VALUES($1)", [
    JSON.stringify({ identity: "example.com", timeMs: 1 }),
  ]);
  const stage = await db.query("SELECT COUNT(*)::int AS n FROM sync_staging");
  assert.equal(stage.rows[0].n, 1);

  await db.query(
    "INSERT INTO sessions(hash, user_id, csrf, expires_at) VALUES('s',$1,'c',0)",
    [first.rows[0].id],
  );
  await db.query("DELETE FROM users WHERE id = $1", [first.rows[0].id]);
  const sessions = await db.query("SELECT COUNT(*)::int AS n FROM sessions");
  assert.equal(sessions.rows[0].n, 0);
});

test("migrations reapply without duplicating schema_migrations", async (t) => {
  const db = await createTestDatabase(t);
  const client = await db.pool.connect();
  try {
    const result = await migrateSchema({ client });
    assert.deepEqual(result.applied, []);
    assert.deepEqual(result.skipped.sort(), listMigrations(MIGRATIONS_DIR).sort());
    const state = await schemaState(db);
    assert.deepEqual(state.pending, []);
    await assertSchemaCurrent(db);
  } finally {
    client.release();
  }
});

test("two concurrent migration runners apply each file exactly once", async (t) => {
  const db = await createTestDatabase(t, { applyMigrations: false });
  const first = await db.pool.connect();
  const second = await db.pool.connect();
  try {
    const results = await Promise.all([
      migrateSchema({ client: first }),
      migrateSchema({ client: second }),
    ]);
    const applied = results.flatMap((result) => result.applied);
    assert.deepEqual(applied.sort(), listMigrations(MIGRATIONS_DIR).sort());
    const rows = await db.query("SELECT COUNT(*)::int AS n FROM schema_migrations");
    assert.equal(rows.rows[0].n, listMigrations(MIGRATIONS_DIR).length);
  } finally {
    first.release();
    second.release();
  }
});

test("migration refuses a search_path without an existing schema", async () => {
  const { Client } = pg;
  const client = new Client({
    connectionString: testDatabaseUrl(),
    options: `-c search_path=absent_${process.pid}_${Date.now()}`,
    application_name: "corz-tests-absent-schema",
  });
  await client.connect();
  try {
    await assert.rejects(migrateSchema({ client }), /schema acessível/i);
    await assert.rejects(schemaState(client), /schema acessível/i);
  } finally {
    await client.end();
  }
});

test("a failing migration rolls back every statement in the run", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "corz-migrations-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, "001-ok.sql"), "CREATE TABLE rollback_probe (id integer PRIMARY KEY);");
  await writeFile(join(dir, "002-bad.sql"), "SELECT * FROM tabela_que_nao_existe;");
  const db = await createTestDatabase(t, { applyMigrations: false, migrationsDir: dir });
  const client = await db.pool.connect();
  try {
    await assert.rejects(migrateSchema({ client, migrationsDir: dir }));
    const { rows } = await client.query(
      "SELECT to_regclass('schema_migrations') IS NULL AS migrations_absent, to_regclass('rollback_probe') IS NULL AS probe_absent",
    );
    assert.equal(rows[0].migrations_absent, true);
    assert.equal(rows[0].probe_absent, true);
  } finally {
    client.release();
  }
});
