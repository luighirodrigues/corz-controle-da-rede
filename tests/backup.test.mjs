import test from "node:test";
import assert from "node:assert/strict";
import pg from "pg";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createEncryptedBackup } from "../scripts/backup.mjs";
import {
  restoreBackup,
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

async function resetDatabase(url) {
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

    // Tampering fails before touching the destination and leaves it empty.
    const tampered = join(dir, "tampered.enc");
    const copy = Buffer.from(bytes);
    copy[copy.length - 1] ^= 1;
    await writeFile(tampered, copy);
    await resetDatabase(destination);
    await assert.rejects(
      () => restoreBackup(tampered, options),
      /decifrar|Formato/,
    );
    await withClient(destination, async (client) => {
      const { rows } = await client.query(
        "SELECT count(*)::int AS n FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname = 'public'",
      );
      assert.equal(rows[0].n, 0);
    });
  } finally {
    await resetDatabase(destination).catch(() => {});
    await resetDatabase(source).catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
});
