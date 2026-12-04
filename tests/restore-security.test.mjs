import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  assertDisposableDestination,
  restoreDatabaseUrl,
  restoreSourceUrl,
  sameDatabase,
  databaseIdentity,
  restoreBackup,
} from "../scripts/restore-check.mjs";
import {
  createEncryptedBackup,
  postgresProcessEnv,
  runPostgresTool,
} from "../scripts/backup.mjs";
import {
  validateDatabaseUrl,
  pgConnectionConfig,
} from "../server/database-url.mjs";

const PANEL = "postgres://painel:segredo-painel@db.exemplo:5432/painel";
const SOURCE = "postgres://app:segredo-app@db.exemplo:5432/corz";
const DESTINATION = "postgres://restauro:segredo-destino@db.exemplo:5432/corz_restore";

test("destination must be explicit, empty-intent and different from source and panel", async () => {
  const identity = await assertDisposableDestination({
    destinationUrl: DESTINATION,
    sourceUrl: SOURCE,
    panelUrl: PANEL,
    confirm: true,
  });
  assert.equal(identity.database, "corz_restore");

  await assert.rejects(
    () =>
      assertDisposableDestination({
        destinationUrl: DESTINATION,
        sourceUrl: SOURCE,
        panelUrl: PANEL,
      }),
    /--confirm/,
  );
  await assert.rejects(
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
  await assert.rejects(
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
  await assert.rejects(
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
    await assert.rejects(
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

test("loopback aliases, trailing dots and resolved endpoints are the same destination", async () => {
  const panel = "postgres://painel:segredo@127.0.0.1:5432/painel";
  for (const host of ["localhost", "localhost.", "[::1]", "127.0.0.1"]) {
    await assert.rejects(
      () =>
        assertDisposableDestination({
          destinationUrl: `postgres://outro:senha@${host}:5432/painel`,
          sourceUrl: "postgres://app:senha@127.0.0.1:5432/corz",
          panelUrl: panel,
          confirm: true,
        }),
      /painel/,
      `host ${host} should be recognized as the panel endpoint`,
    );
  }
  await assert.rejects(
    () =>
      assertDisposableDestination({
        destinationUrl: "postgres://app:senha@localhost:5432/corz",
        sourceUrl: "postgres://app:senha@127.0.0.1:5432/corz",
        panelUrl: panel,
        confirm: true,
      }),
    /origem/,
  );
});

test("database identity ignores the user and normalizes loopback and the port", () => {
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
  assert.equal(
    sameDatabase(
      databaseIdentity("postgres://a:1@localhost:5432/db"),
      databaseIdentity("postgres://b:2@127.0.0.1/db"),
    ),
    true,
  );
  assert.equal(
    sameDatabase(
      databaseIdentity("postgres://a:1@localhost.:5432/db"),
      databaseIdentity("postgres://a:1@[::1]:5432/db"),
    ),
    true,
  );
});

test("connection parameters that can redirect the target are refused", () => {
  for (const parameter of [
    "host=outro",
    "hostaddr=127.0.0.1",
    "port=1",
    "user=outro",
    "password=outra",
    "dbname=outra",
    "service=outro",
    "passfile=outro",
    "options=-c%20search_path%3Doutro",
  ]) {
    const name = parameter.split("=")[0];
    assert.throws(
      () => validateDatabaseUrl(`postgres://app:senha@host:5432/db?${parameter}`),
      new RegExp(name),
      `${name} must be refused`,
    );
  }
  assert.throws(
    () =>
      validateDatabaseUrl(
        "postgres://app:senha@host:5432/db?sslmode=require&sslmode=disable",
      ),
    /duplicado/,
  );
  assert.throws(
    () => validateDatabaseUrl("postgres://app:senha@host:5432/db?sslmode=oportunista"),
    /sslmode inválido/,
  );
});

test("TLS policy and PG* environment share one normalized configuration", () => {
  const loopback =
    "postgres://app:senha-sintetica@127.0.0.1:55432/corz?application_name=corz-restore&connect_timeout=7";
  const previous = {
    PGSSLMODE: process.env.PGSSLMODE,
    PGOPTIONS: process.env.PGOPTIONS,
    PGPASSFILE: process.env.PGPASSFILE,
    PGHOST: process.env.PGHOST,
    PGUSER: process.env.PGUSER,
  };
  process.env.PGSSLMODE = "require";
  process.env.PGOPTIONS = "-c search_path=outro";
  process.env.PGPASSFILE = "arquivo-herdado";
  process.env.PGHOST = "host-herdado";
  process.env.PGUSER = "usuario-herdado";
  try {
    const env = postgresProcessEnv(loopback);
    assert.equal(env.PGHOST, "127.0.0.1");
    assert.equal(env.PGPORT, "55432");
    assert.equal(env.PGDATABASE, "corz");
    assert.equal(env.PGUSER, "app");
    assert.equal(env.PGPASSWORD, "senha-sintetica");
    assert.equal(env.PGSSLMODE, "disable");
    assert.equal(env.PGOPTIONS, undefined);
    assert.notEqual(env.PGPASSFILE, "arquivo-herdado");
    assert.equal(existsSync(env.PGPASSFILE), false);
    assert.equal(env.PGAPPNAME, "corz-restore");
    assert.equal(env.PGCONNECT_TIMEOUT, "7");

    const config = pgConnectionConfig(loopback);
    assert.equal(config.host, env.PGHOST);
    assert.equal(String(config.port), env.PGPORT);
    assert.equal(config.database, env.PGDATABASE);
    assert.equal(config.user, env.PGUSER);
    assert.equal(config.password, env.PGPASSWORD);
    assert.equal(config.application_name, env.PGAPPNAME);
    assert.equal(config.connectionTimeoutMillis, 7000);
    assert.equal(config.ssl, false);

    const remote = postgresProcessEnv(
      "postgres://app:senha@db.exemplo:5432/corz?sslmode=verify-full",
    );
    assert.equal(remote.PGSSLMODE, "verify-full");
    assert.equal(
      pgConnectionConfig(
        "postgres://app:senha@db.exemplo:5432/corz?sslmode=verify-full",
      ).ssl.rejectUnauthorized,
      true,
    );
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }

  assert.throws(
    () => postgresProcessEnv("postgres://app:senha@db.exemplo:5432/corz"),
    /verify-full/,
  );
  assert.throws(
    () =>
      postgresProcessEnv(
        "postgres://app:senha@db.exemplo:5432/corz?sslmode=require",
      ),
    /verify-full/,
  );
  assert.throws(
    () =>
      postgresProcessEnv(
        "postgres://app:senha@127.0.0.1:5432/corz?sslmode=disable&sslrootcert=ca.pem",
      ),
    /certificados/,
  );
});

test("libpq password-file fallback is disabled by explicit configuration", () => {
  const previous = {
    PGPASSFILE: process.env.PGPASSFILE,
    PGPASSWORD: process.env.PGPASSWORD,
  };
  process.env.PGPASSFILE = "arquivo-do-operador";
  process.env.PGPASSWORD = "senha-herdada";
  try {
    const env = postgresProcessEnv("postgres://app@127.0.0.1:5432/corz");
    assert.equal(env.PGPASSWORD, undefined);
    assert.notEqual(env.PGPASSFILE, process.env.PGPASSFILE);
    assert.equal(existsSync(env.PGPASSFILE), false);
    assert.equal(env.PGPASSFILE.includes(".pgpass"), false);

    const config = pgConnectionConfig("postgres://app@127.0.0.1:5432/corz");
    // node-postgres never reads ~/.pgpass; the pool only receives the empty
    // configured password.
    assert.equal(config.password, "");
  } finally {
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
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

test("the panel is the default restore origin unless RESTORE_SOURCE_URL is explicit", () => {
  assert.equal(restoreSourceUrl({}, PANEL), PANEL);
  assert.equal(
    restoreSourceUrl({ RESTORE_SOURCE_URL: SOURCE }, PANEL),
    SOURCE,
  );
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
    // Without RESTORE_SOURCE_URL the panel is the origin, so the panel itself is
    // always refused as a destination.
    await assert.rejects(
      () =>
        restoreBackup(file, {
          destinationUrl: PANEL,
          panelUrl: PANEL,
          key: Buffer.alloc(32, 1),
          confirm: true,
        }),
      /painel/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  assert.throws(() => validateDatabaseUrl("sqlite://corz"), /postgres/);
});
