import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  assertDisposableDestination,
  restoreDatabaseUrl,
  sameDatabase,
  databaseIdentity,
  restoreBackup,
} from "../scripts/restore-check.mjs";
import {
  createEncryptedBackup,
  postgresProcessEnv,
  runPostgresTool,
} from "../scripts/backup.mjs";
import { validateDatabaseUrl } from "../server/database-url.mjs";

const PANEL = "postgres://painel:segredo-painel@db.exemplo:5432/painel";
const SOURCE = "postgres://app:segredo-app@db.exemplo:5432/corz";
const DESTINATION = "postgres://restauro:segredo-destino@db.exemplo:5432/corz_restore";

test("destination must be explicit, empty-intent and different from source and panel", () => {
  const identity = assertDisposableDestination({
    destinationUrl: DESTINATION,
    sourceUrl: SOURCE,
    panelUrl: PANEL,
    confirm: true,
  });
  assert.equal(identity.database, "corz_restore");

  assert.throws(
    () =>
      assertDisposableDestination({
        destinationUrl: DESTINATION,
        sourceUrl: SOURCE,
        panelUrl: PANEL,
      }),
    /--confirm/,
  );
  assert.throws(
    () =>
      assertDisposableDestination({
        destinationUrl: undefined,
        sourceUrl: SOURCE,
        panelUrl: PANEL,
        confirm: true,
      }),
    /RESTORE_DATABASE_URL/,
  );
  // Same host/port/database with only a different user is still the origin.
  assert.throws(
    () =>
      assertDisposableDestination({
        destinationUrl: SOURCE.replace("app", "outro"),
        sourceUrl: SOURCE,
        panelUrl: PANEL,
        confirm: true,
      }),
    /origem/,
  );
  // Same host/port/database with only a different user is still the panel.
  assert.throws(
    () =>
      assertDisposableDestination({
        destinationUrl: "postgres://outro:senha@db.exemplo:5432/painel",
        sourceUrl: SOURCE,
        panelUrl: PANEL,
        confirm: true,
      }),
    /painel/,
  );
  for (const database of ["postgres", "template0", "template1"])
    assert.throws(
      () =>
        assertDisposableDestination({
          destinationUrl: `postgres://app:senha@db.exemplo:5432/${database}`,
          sourceUrl: SOURCE,
          panelUrl: PANEL,
          confirm: true,
        }),
      /sistema/,
    );
});

test("database identity ignores the user and normalizes the port", () => {
  assert.equal(
    sameDatabase(
      databaseIdentity("postgres://a:1@host:5432/db"),
      databaseIdentity("postgres://b:2@host/db"),
    ),
    true,
  );
  assert.equal(
    sameDatabase(
      databaseIdentity("postgres://a:1@host:5432/db"),
      databaseIdentity("postgres://a:1@host:5433/db"),
    ),
    false,
  );
});

test("restore destination comes from an explicit file before a direct variable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "corz-restore-env-"));
  try {
    const file = join(dir, "destination.url");
    await writeFile(file, `${DESTINATION}\n`, { mode: 0o600 });
    assert.equal(
      restoreDatabaseUrl({
        RESTORE_DATABASE_URL_FILE: file,
        RESTORE_DATABASE_URL: "postgres://ignorado:segredo@host:5432/ignorado",
      }),
      DESTINATION,
    );
    assert.throws(
      () => restoreDatabaseUrl({ RESTORE_DATABASE_URL: "" }),
      /DATABASE_URL/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("tool output and connection errors stay redacted", async () => {
  const url = "postgres://app:super-segredo-sintetico@127.0.0.1:1/corz";
  await assert.rejects(
    () => runPostgresTool("corz-pg-tool-inexistente-78ab179", [], url),
    (error) => {
      assert.match(error.message, /não encontrado|não pôde ser executado/);
      assert.equal(error.message.includes("super-segredo-sintetico"), false);
      assert.equal(error.message.includes("postgres://"), false);
      return true;
    },
  );
  const env = postgresProcessEnv(url);
  assert.equal(env.PGHOST, "127.0.0.1");
  assert.equal(env.PGPORT, "1");
  assert.equal(env.PGDATABASE, "corz");
  assert.equal(env.PGUSER, "app");
  assert.equal(env.PGPASSWORD, "super-segredo-sintetico");
});

test("backup and restore refuse invalid keys or missing explicit confirmation before connecting", async () => {
  await assert.rejects(
    () => createEncryptedBackup(SOURCE, "x.enc", Buffer.alloc(31)),
    /32 bytes/,
  );
  await assert.rejects(
    () => restoreBackup("backup-inexistente.enc", {}),
    /não existe/,
  );
  const dir = await mkdtemp(join(tmpdir(), "corz-restore-guard-"));
  try {
    const file = join(dir, "backup.enc");
    await writeFile(file, "CONTEUDO", { mode: 0o600 });
    await assert.rejects(
      () =>
        restoreBackup(file, {
          destinationUrl: DESTINATION,
          sourceUrl: SOURCE,
          panelUrl: PANEL,
          key: Buffer.alloc(32, 1),
        }),
      /--confirm/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  assert.throws(() => validateDatabaseUrl("sqlite://corz"), /postgres/);
});
