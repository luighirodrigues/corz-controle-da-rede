import test from "node:test";
import assert from "node:assert/strict";
import pg from "pg";
import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import {
  createEncryptedBackup,
  postgresProcessEnv,
} from "../scripts/backup.mjs";
import {
  restoreBackup,
  restoreAuthenticatedBackup,
  authenticateBackup,
  verifiedBackupChunks,
  databaseIdentity,
  sameDatabase,
} from "../scripts/restore-check.mjs";
import {
  validateDatabaseUrl,
  databaseUrlFromEnv,
} from "../server/database-url.mjs";
import { migrateSchema } from "../server/migrations/runner.mjs";

const { Client } = pg;

const markers = {
  account: "SINTETICO-CONTA-78AB179",
  preserved: "SINTETICO-PRESERVADO-78AB179",
  password: "hash-sintetico-78ab179",
  factor: "fator-sintetico-78ab179",
  session: "sessao-sintetica-78ab179",
};

// Backup tests own dedicated databases. They never read .env and never accept
// TEST_DATABASE_URL as a shortcut: source and destination are explicit and
// must differ from each other and from the panel connection.
function testUrls() {
  const env = process.env;
  if (!env.TEST_BACKUP_SOURCE_URL || !env.TEST_BACKUP_DESTINATION_URL)
    throw new Error(
      "Defina TEST_BACKUP_SOURCE_URL e TEST_BACKUP_DESTINATION_URL com bases PostgreSQL descartáveis distintas para os testes de backup.",
    );
  const source = validateDatabaseUrl(env.TEST_BACKUP_SOURCE_URL);
  const destination = validateDatabaseUrl(env.TEST_BACKUP_DESTINATION_URL);
  const sourceIdentity = databaseIdentity(source);
  const destinationIdentity = databaseIdentity(destination);
  if (sameDatabase(sourceIdentity, destinationIdentity))
    throw new Error(
      "TEST_BACKUP_SOURCE_URL e TEST_BACKUP_DESTINATION_URL devem apontar a bases distintas.",
    );
  if (env.DATABASE_URL || env.DATABASE_URL_FILE) {
    const panel = databaseIdentity(databaseUrlFromEnv(env));
    if (
      sameDatabase(sourceIdentity, panel) ||
      sameDatabase(destinationIdentity, panel)
    )
      throw new Error(
        "Os testes de backup não podem usar o banco do painel como origem ou destino.",
      );
  }
  return { source, destination };
}

async function withClient(url, callback) {
  const client = new Client({
    connectionString: url,
    application_name: "corz-backup-tests",
  });
  await client.connect();
  try {
    return await callback(client);
  } finally {
    await client.end().catch(() => {});
  }
}

// A reset is destructive; only the two dedicated bases named by this round are
// eligible. An ambiguous configuration can never drop the panel or another DB.
async function resetDatabase(url) {
  const { source, destination } = testUrls();
  const identity = databaseIdentity(url);
  const eligible =
    identity.database.startsWith("corz_backup_") &&
    [source, destination].some((candidate) =>
      sameDatabase(databaseIdentity(candidate), identity),
    );
  if (!eligible)
    throw new Error(
      "Reset recusado: use apenas as bases dedicadas corz_backup_* desta rodada.",
    );
  await withClient(url, async (client) => {
    await client.query("DROP SCHEMA IF EXISTS public CASCADE");
    await client.query("CREATE SCHEMA public");
  });
}

async function migrate(url) {
  await withClient(url, (client) => migrateSchema({ client }));
}

async function seed(url) {
  await withClient(url, async (client) => {
    await client.query(
      "INSERT INTO users(name,username,password_hash,role,created_at,status,auth_version,credentials_at,mfa_secret,mfa_step,mfa_enabled) VALUES($1,'admin',$2,'admin','2026-01-01T00:00:00.000Z','active',1,0,$3,-1,1)",
      [markers.account, markers.password, markers.factor],
    );
    await client.query(
      "INSERT INTO sessions(hash,user_id,csrf,expires_at,auth_version) SELECT $1,id,'csrf-sintetico',9999999999999,1 FROM users WHERE username='admin'",
      [markers.session],
    );
    await client.query(
      "INSERT INTO auth_challenges(hash,user_id,purpose,expires_at,auth_version) SELECT 'desafio-sintetico',id,'login',9999999999999,1 FROM users WHERE username='admin'",
    );
    await client.query(
      "INSERT INTO recovery_codes(hash,user_id) SELECT 'codigo-sintetico',id FROM users WHERE username='admin'",
    );
    await client.query(
      "INSERT INTO auth_limits(key,count,expires_at) VALUES('sintetico:127.0.0.1',5,9999999999999)",
    );
    await client.query(
      "INSERT INTO security_audit(at,actor,target,action,result,ip,request_id) VALUES(1,NULL,NULL,'login','success','127.0.0.1','fixture')",
    );
    await client.query(
      "INSERT INTO queries(identity,occurrence,precise_time,time_ms,domain,hostname,client,blocked,reason) VALUES('sintetico',1,'2026-01-01T00:00:00.000Z',1,'example.test','example.test','10.0.0.1',0,'fixture')",
    );
    await client.query(
      "INSERT INTO state(key,value) VALUES('sync',$1::jsonb)",
      [JSON.stringify({ lastSuccess: "2026-01-01T00:00:00.000Z", lastError: null })],
    );
    await client.query(
      "INSERT INTO audit(action,domain,rule,actor,status,created_at,detail) VALUES('fixture','example.test','rule','fixture','ok','2026-01-01T00:00:00.000Z',$1)",
      [markers.preserved],
    );
    await client.query(
      "INSERT INTO managed_rules(rule,domain,created_at,created_by) VALUES('rule-sintetica','example.test','2026-01-01T00:00:00.000Z','fixture')",
    );
  });
}

async function count(url, table) {
  return withClient(url, async (client) => {
    const { rows } = await client.query(`SELECT count(*)::int AS n FROM ${table}`);
    return rows[0].n;
  });
}

async function userObjectCount(url) {
  return withClient(url, async (client) => {
    const { rows } = await client.query(`
      SELECT count(*)::int AS n FROM (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r','p','v','m','f','S')
           AND n.nspname NOT IN ('pg_catalog','information_schema')
           AND n.nspname NOT LIKE 'pg_toast%'
           AND n.nspname NOT LIKE 'pg_temp_%'
        UNION ALL
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname NOT IN ('pg_catalog','information_schema')
           AND n.nspname NOT LIKE 'pg_toast%'
           AND n.nspname NOT LIKE 'pg_temp_%'
        UNION ALL
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE t.typtype IN ('c','d','e','r','m')
           AND n.nspname NOT IN ('pg_catalog','information_schema')
           AND n.nspname NOT LIKE 'pg_toast%'
           AND n.nspname NOT LIKE 'pg_temp_%'
        UNION ALL
        SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql'
        UNION ALL
        SELECT 1 FROM pg_largeobject_metadata
      ) objects
    `);
    return rows[0].n;
  });
}

async function publicOid(url) {
  return withClient(url, async (client) => {
    const { rows } = await client.query(
      "SELECT oid::int AS oid FROM pg_namespace WHERE nspname = 'public'",
    );
    return rows[0].oid;
  });
}

async function hasPlpgsql(url) {
  return withClient(url, async (client) => {
    const { rows } = await client.query(
      "SELECT count(*)::int AS n FROM pg_extension WHERE extname = 'plpgsql'",
    );
    return rows[0].n === 1;
  });
}

async function decryptBackupToBuffer(file, key) {
  const bytes = await readFile(file);
  assert.equal(bytes.subarray(0, 8).toString(), "CORZBK01");
  const decipher = createDecipheriv("aes-256-gcm", key, bytes.subarray(8, 20));
  decipher.setAAD(Buffer.from("corz-backup-v1"));
  decipher.setAuthTag(bytes.subarray(20, 36));
  return Buffer.concat([decipher.update(bytes.subarray(36)), decipher.final()]);
}

async function encryptBufferToFile(buffer, file, key) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from("corz-backup-v1"));
  const ciphertext = Buffer.concat([cipher.update(buffer), cipher.final()]);
  await writeFile(
    file,
    Buffer.concat([
      Buffer.from("CORZBK01"),
      nonce,
      cipher.getAuthTag(),
      ciphertext,
    ]),
    { mode: 0o600 },
  );
}

test("encrypted pg_dump backup restores into an empty disposable database and repeats cleanly", async () => {
  const { source, destination } = testUrls();
  // The panel URL is synthetic: only the host/port/database identity matters.
  const panelUrl = "postgres://painel:segredo-sintetico@127.0.0.1:1/painel";
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-test-"));
  const encrypted = join(dir, "corz.enc");
  const key = Buffer.alloc(32, 9);
  const options = {
    destinationUrl: destination,
    sourceUrl: source,
    panelUrl,
    key,
    confirm: true,
  };
  try {
    await resetDatabase(source);
    await migrate(source);
    await seed(source);
    await resetDatabase(destination);

    await createEncryptedBackup(source, encrypted, key);
    const bytes = await readFile(encrypted);
    assert.equal(bytes.subarray(0, 8).toString(), "CORZBK01");
    assert.equal(bytes.includes(Buffer.from(markers.preserved)), false);
    assert.equal(bytes.includes(Buffer.from(markers.password)), false);
    assert.equal(bytes.includes(Buffer.from(markers.factor)), false);
    // Repeating the backup onto the same file never overwrites a previous one.
    await assert.rejects(
      () => createEncryptedBackup(source, encrypted, key),
      /já existe/,
    );

    const result = await restoreBackup(encrypted, options);
    assert.equal(result.quarantined, true);
    assert.equal(result.database, databaseIdentity(destination).database);

    await withClient(destination, async (client) => {
      const users = (await client.query("SELECT * FROM users")).rows;
      assert.equal(users.length, 1);
      assert.equal(users[0].status, "pending");
      assert.equal(users[0].password_hash, "recovery-required");
      assert.equal(users[0].mfa_secret, null);
      assert.equal(users[0].mfa_step, -1);
      assert.equal(users[0].mfa_enabled, 1);
      assert.equal(users[0].auth_version, 2);
      for (const table of [
        "sessions",
        "auth_challenges",
        "recovery_codes",
        "auth_limits",
      ])
        assert.equal(
          (await client.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0]
            .n,
          0,
          `${table} should be empty after quarantine`,
        );
      // Synthetic data that serves the drill is preserved.
      assert.equal(
        (await client.query("SELECT detail FROM audit")).rows[0].detail,
        markers.preserved,
      );
      assert.equal(
        (await client.query("SELECT count(*)::int AS n FROM queries")).rows[0].n,
        1,
      );
      assert.equal(
        (await client.query("SELECT count(*)::int AS n FROM security_audit"))
          .rows[0].n,
        1,
      );
      assert.equal(
        (await client.query("SELECT count(*)::int AS n FROM managed_rules"))
          .rows[0].n,
        1,
      );
      const sync = (
        await client.query("SELECT value FROM state WHERE key='sync'")
      ).rows[0].value;
      assert.equal(sync.lastSuccess, "2026-01-01T00:00:00.000Z");
      const quarantine = (
        await client.query(
          "SELECT value FROM state WHERE key='restoreQuarantine'",
        )
      ).rows[0].value;
      assert.equal(quarantine.identityReconciliationRequired, true);
    });

    // A second restore into the now non-empty destination is refused.
    await assert.rejects(() => restoreBackup(encrypted, options), /não está vazio/);

    // The empty check also sees non-relational objects (function and type).
    await resetDatabase(destination);
    await withClient(destination, async (client) => {
      await client.query(
        "CREATE FUNCTION public.marcador_sintetico() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
      );
      await client.query(
        "CREATE TYPE public.marcador_sintetico_tipo AS ENUM ('a')",
      );
    });
    await assert.rejects(() => restoreBackup(encrypted, options), /não está vazio/);

    // Repetition after an explicit reset works and leaves the same quarantine.
    await resetDatabase(destination);
    await restoreBackup(encrypted, options);
    assert.equal(await count(destination, "sessions"), 0);
    assert.equal(await count(destination, "queries"), 1);
    await withClient(destination, async (client) => {
      assert.equal(
        (await client.query("SELECT status FROM users")).rows[0].status,
        "pending",
      );
    });

    // Tampering fails during authentication, before any SQL reaches psql, and
    // leaves the destination exactly as it was.
    const tampered = join(dir, "tampered.enc");
    const copy = Buffer.from(bytes);
    copy[copy.length - 1] ^= 1;
    await writeFile(tampered, copy);
    await resetDatabase(destination);
    const beforeOid = await publicOid(destination);
    await assert.rejects(
      () => restoreBackup(tampered, options),
      /decifrar|Formato/,
    );
    assert.equal(await publicOid(destination), beforeOid);
    assert.equal(await userObjectCount(destination), 0);
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});

test("two concurrent restores serialize the empty check and only one commits", async () => {
  const { source, destination } = testUrls();
  const panelUrl = "postgres://painel:segredo-sintetico@127.0.0.1:1/painel";
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-race-"));
  const encrypted = join(dir, "corz.enc");
  const key = Buffer.alloc(32, 21);
  const options = {
    destinationUrl: destination,
    sourceUrl: source,
    panelUrl,
    key,
    confirm: true,
  };
  try {
    await resetDatabase(source);
    await migrate(source);
    await seed(source);
    await resetDatabase(destination);
    await createEncryptedBackup(source, encrypted, key);

    const results = await Promise.allSettled([
      restoreBackup(encrypted, options),
      restoreBackup(encrypted, options),
    ]);
    const fulfilled = results.filter((result) => result.status === "fulfilled");
    const rejected = results.filter((result) => result.status === "rejected");
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 1);
    assert.match(rejected[0].reason.message, /não está vazio/);
    assert.equal(await count(destination, "sessions"), 0);
    assert.equal(await count(destination, "queries"), 1);

    await withClient(destination, async (client) => {
      const quarantine = (
        await client.query(
          "SELECT value FROM state WHERE key='restoreQuarantine'",
        )
      ).rows[0].value;
      assert.equal(quarantine.identityReconciliationRequired, true);
    });
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});

test("quarantine failure rolls back restored data without dropping preexisting objects", async () => {
  const { source, destination } = testUrls();
  const panelUrl = "postgres://painel:segredo-sintetico@127.0.0.1:1/painel";
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-quarantine-"));
  const encrypted = join(dir, "corz.enc");
  const key = Buffer.alloc(32, 31);
  const options = {
    destinationUrl: destination,
    sourceUrl: source,
    panelUrl,
    key,
    confirm: true,
  };
  try {
    await resetDatabase(source);
    await migrate(source);
    await seed(source);
    // An authenticated dump without `state` restores successfully but makes the
    // quarantine INSERT fail, exercising rollback after SQL was applied.
    await withClient(source, (client) => client.query("DROP TABLE state"));
    await resetDatabase(destination);
    const beforeOid = await publicOid(destination);
    assert.equal(await hasPlpgsql(destination), true);
    await createEncryptedBackup(source, encrypted, key);

    await assert.rejects(
      () => restoreBackup(encrypted, options),
      /quarentena|confirmada/,
    );
    assert.equal(await publicOid(destination), beforeOid);
    assert.equal(await userObjectCount(destination), 0);
    assert.equal(await hasPlpgsql(destination), true);
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});

test("a generation failure after authentication never commits partial SQL", async () => {
  const { source, destination } = testUrls();
  const panelUrl = "postgres://painel:segredo-sintetico@127.0.0.1:1/painel";
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-generation-"));
  const encrypted = join(dir, "corz.enc");
  const broken = join(dir, "broken.enc");
  const key = Buffer.alloc(32, 41);
  const options = {
    destinationUrl: destination,
    sourceUrl: source,
    panelUrl,
    key,
    confirm: true,
  };
  try {
    await resetDatabase(source);
    await migrate(source);
    await seed(source);
    await resetDatabase(destination);
    await createEncryptedBackup(source, encrypted, key);

    // Authenticate a valid dump, then re-encrypt a truncated copy. The GCM tag is
    // valid, so the failure must come from pg_restore SQL generation.
    const plain = await decryptBackupToBuffer(encrypted, key);
    await encryptBufferToFile(plain.subarray(0, plain.length - 1), broken, key);
    const beforeOid = await publicOid(destination);
    await assert.rejects(
      () => restoreBackup(broken, options),
      /pg_restore|gerar a restauração|restaurar/,
    );
    assert.equal(await publicOid(destination), beforeOid);
    assert.equal(await userObjectCount(destination), 0);
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});

// Defensive regression: authenticate one backup, then swap the path with a
// distinct valid backup (same key) before the second pass. No byte of the
// unauthenticated replacement may reach the decipher or pg_restore.
test("a backup replaced between passes never reaches the interpreter", async () => {
  const { source, destination } = testUrls();
  const panelUrl = "postgres://painel:segredo-sintetico@127.0.0.1:1/painel";
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-swap-"));
  const first = join(dir, "first.enc");
  const second = join(dir, "second.enc");
  const key = Buffer.alloc(32, 51);
  try {
    await resetDatabase(source);
    await migrate(source);
    await seed(source);
    await createEncryptedBackup(source, first, key);
    const firstBytes = await readFile(first);
    // A second synthetic dump that differs from the first.
    await withClient(source, (client) =>
      client.query(
        "INSERT INTO audit(action,domain,rule,actor,status,created_at,detail) VALUES('fixture','example.test','rule','fixture','ok','2026-01-02T00:00:00.000Z','SINTETICO-SEGUNDO-BACKUP')",
      ),
    );
    await createEncryptedBackup(source, second, key);
    const secondBytes = await readFile(second);

    await resetDatabase(destination);
    const beforeOid = await publicOid(destination);
    const snapshot = await authenticateBackup(first, key);

    // Replace the authenticated path with the other valid backup.
    await writeFile(first, secondBytes);
    const iterator = verifiedBackupChunks(first, snapshot, key);
    await assert.rejects(() => iterator.next(), /mudou durante a restauração/);

    // The full path also refuses before committing anything to the destination.
    await assert.rejects(
      () =>
        restoreAuthenticatedBackup(first, snapshot, {
          destinationUrl: destination,
          sourceUrl: source,
          panelUrl,
          key,
          confirm: true,
        }),
      /mudou durante a restauração/,
    );
    assert.equal(await publicOid(destination), beforeOid);
    assert.equal(await userObjectCount(destination), 0);

    // Same original header and length, one divergent ciphertext block: the
    // per-block digest must stop it before decryption. Synthetic corruption.
    const mutated = Buffer.from(firstBytes);
    mutated[36] ^= 1;
    await writeFile(first, mutated);
    const blockIterator = verifiedBackupChunks(first, snapshot, key);
    await assert.rejects(
      () => blockIterator.next(),
      /mudou durante a restauração/,
    );
    assert.equal(await publicOid(destination), beforeOid);

    // Sanity: the replacement is a valid backup that restores when it is the
    // file actually authenticated.
    await writeFile(first, secondBytes);
    await restoreBackup(first, {
      destinationUrl: destination,
      sourceUrl: source,
      panelUrl,
      key,
      confirm: true,
    });
    assert.equal(await count(destination, "sessions"), 0);
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});

// The libpq tools must not fall back to an operator password file when the
// normalized configuration has no password. The synthetic pgpass proves the
// fallback is real in libpq and that PGPASSFILE closes it.
test("libpq does not silently read the operator password file", async () => {
  const { source } = testUrls();
  const parsed = new URL(source);
  const password = decodeURIComponent(parsed.password);
  assert.notEqual(password, "");
  const dir = await mkdtemp(join(tmpdir(), "corz-pgpass-"));
  const operatorFile = join(dir, "operator.pgpass");
  const escape = (value) =>
    String(value).replaceAll("\\", "\\\\").replaceAll(":", "\\:");
  const database = decodeURIComponent(parsed.pathname.replace(/^\//, ""));
  const user = decodeURIComponent(parsed.username);
  const line = [
    escape(parsed.hostname),
    escape(parsed.port || "5432"),
    escape(database),
    escape(user),
    escape(password),
  ].join(":");
  const psql = (env) =>
    spawnSync("psql", ["-X", "-w", "-q", "-t", "-A", "-c", "select 1"], {
      env,
      windowsHide: true,
      stdio: "ignore",
    }).status;
  try {
    await mkdir(dir, { recursive: true });
    await writeFile(operatorFile, `${line}\n`, { mode: 0o600 });

    // A valid operator password file is inherited by the process, but the
    // normalized environment replaces it with a nonexistent sentinel.
    const noPassword = new URL(source);
    noPassword.password = "";
    const env = postgresProcessEnv(noPassword.toString(), {
      PGPASSFILE: operatorFile,
    });
    assert.equal(env.PGPASSWORD, undefined);
    assert.notEqual(env.PGPASSFILE, operatorFile);
    assert.equal(existsSync(env.PGPASSFILE), false);
    assert.notEqual(
      psql(env),
      0,
      "psql must fail closed when no password is configured",
    );

    // Control: the same synthetic file satisfies libpq when it is actually
    // passed as PGPASSFILE, proving the credential would otherwise be used.
    const control = { ...env, PGPASSFILE: operatorFile };
    assert.equal(
      psql(control),
      0,
      "the synthetic password file must be valid for the control connection",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
