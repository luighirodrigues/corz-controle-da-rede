import { createDecipheriv } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  readFileSync,
  openSync,
  readSync,
  closeSync,
  existsSync,
} from "node:fs";
import { mkdtemp, rm, chmod } from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createPostgres } from "../server/postgres.mjs";
import {
  validateDatabaseUrl,
  databaseUrlFromEnv,
} from "../server/database-url.mjs";
import { runPostgresTool, readBackupKey } from "./backup.mjs";

const CIPHER_AAD = Buffer.from("corz-backup-v1");
const SYSTEM_DATABASES = new Set(["postgres", "template0", "template1"]);
const QUARANTINE_KEY = "restoreQuarantine";

function fail(message) {
  const error = new Error(message);
  error.restorePublic = true;
  return error;
}

export function databaseIdentity(value) {
  const url = new URL(validateDatabaseUrl(value));
  return {
    host: url.hostname.toLowerCase().replace(/^\[|\]$/g, ""),
    port: url.port || "5432",
    database: decodeURIComponent(url.pathname.replace(/^\//, "")),
  };
}

// Host, port and database only: changing the user does not make the destination
// different from the origin or from the active panel connection.
export function sameDatabase(left, right) {
  return (
    left.host === right.host &&
    left.port === right.port &&
    left.database === right.database
  );
}

export function assertDisposableDestination({
  destinationUrl,
  sourceUrl,
  panelUrl,
  confirm,
} = {}) {
  if (!destinationUrl)
    throw fail(
      "Informe o destino descartável em RESTORE_DATABASE_URL ou RESTORE_DATABASE_URL_FILE.",
    );
  const destinationValue = validateDatabaseUrl(destinationUrl);
  if (!confirm)
    throw fail(
      "Confirme explicitamente o destino descartável com --confirm antes de restaurar.",
    );
  const identity = databaseIdentity(destinationValue);
  if (SYSTEM_DATABASES.has(identity.database.toLowerCase()))
    throw fail("O destino do restauro não pode ser uma base de sistema.");
  if (sourceUrl && sameDatabase(identity, databaseIdentity(sourceUrl)))
    throw fail("O destino do restauro é igual à origem do backup.");
  if (panelUrl && sameDatabase(identity, databaseIdentity(panelUrl)))
    throw fail("O destino do restauro é o banco do painel em uso.");
  return identity;
}

export function restoreDatabaseUrl(env = process.env) {
  const file = env.RESTORE_DATABASE_URL_FILE;
  if (file) {
    let value;
    try {
      value = readFileSync(file, "utf8").trim();
    } catch {
      throw fail("Não foi possível ler RESTORE_DATABASE_URL_FILE.");
    }
    return validateDatabaseUrl(value);
  }
  return validateDatabaseUrl(env.RESTORE_DATABASE_URL);
}

export function panelDatabaseUrl(env = process.env) {
  if (!env.DATABASE_URL_FILE && !env.DATABASE_URL)
    throw fail(
      "Configure DATABASE_URL ou DATABASE_URL_FILE para provar que o destino não é a conexão ativa.",
    );
  return databaseUrlFromEnv(env);
}

async function assertEmptyDatabase(query) {
  let rows;
  try {
    ({ rows } = await query(
      "SELECT count(*)::int AS n FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','f','S') AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp_%'",
    ));
  } catch {
    throw fail("Não foi possível verificar se o destino do restauro está vazio.");
  }
  if (Number(rows[0]?.n) !== 0)
    throw fail(
      "O destino do restauro não está vazio. Use uma base descartável recém-criada.",
    );
}

export async function quarantineRestoredDatabase(db) {
  await db.transaction(async (client) => {
    await client.query("DELETE FROM sessions");
    await client.query("DELETE FROM auth_challenges");
    await client.query("DELETE FROM recovery_codes");
    await client.query("DELETE FROM auth_limits");
    await client.query(
      "UPDATE users SET status='pending',mfa_enabled=1,password_hash='recovery-required',mfa_secret=NULL,mfa_step=-1,auth_version=auth_version+1",
    );
    await client.query(
      "INSERT INTO state(key,value) VALUES($1,$2::jsonb) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
      [
        QUARANTINE_KEY,
        JSON.stringify({
          at: new Date().toISOString(),
          identityReconciliationRequired: true,
        }),
      ],
    );
  });
}

async function decryptToFile(source, destination, key) {
  let input;
  try {
    input = openSync(source, "r");
    const header = Buffer.alloc(36);
    if (
      readSync(input, header, 0, 36, null) !== 36 ||
      header.subarray(0, 8).toString() !== "CORZBK01"
    )
      throw fail("Formato de backup inválido.");
    const cipher = createDecipheriv("aes-256-gcm", key, header.subarray(8, 20));
    cipher.setAAD(CIPHER_AAD);
    cipher.setAuthTag(header.subarray(20, 36));
    await pipeline(
      createReadStream(source, { start: 36 }),
      cipher,
      createWriteStream(destination, { flags: "wx", mode: 0o600 }),
    );
    await chmod(destination, 0o600).catch(() => {});
  } catch (error) {
    if (error.restorePublic) throw error;
    throw fail("Não foi possível decifrar o backup. Verifique a chave e a integridade do arquivo.");
  } finally {
    if (input !== undefined) closeSync(input);
  }
}

async function failClosed(destinationUrl) {
  let db;
  try {
    db = createPostgres({
      databaseUrl: destinationUrl,
      applicationName: "corz-restore-cleanup",
    });
    await db.query("DROP SCHEMA IF EXISTS public CASCADE");
    await db.query("CREATE SCHEMA public");
    return true;
  } catch {
    return false;
  } finally {
    await db?.close().catch(() => {});
  }
}

export async function restoreBackup(
  backupFile,
  { destinationUrl, sourceUrl, panelUrl, key, confirm } = {},
) {
  if (!existsSync(backupFile)) throw fail("O arquivo de backup não existe.");
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw fail("Chave de backup exige 32 bytes.");
  const identity = assertDisposableDestination({
    destinationUrl,
    sourceUrl,
    panelUrl,
    confirm,
  });
  const destination = validateDatabaseUrl(destinationUrl);
  const dir = await mkdtemp(join(tmpdir(), "corz-restore-"));
  await chmod(dir, 0o700).catch(() => {});
  let db;
  try {
    try {
      db = createPostgres({
        databaseUrl: destination,
        applicationName: "corz-restore",
      });
    } catch {
      throw fail("Destino do restauro indisponível ou inválido.");
    }
    await assertEmptyDatabase(db.query);
    const plain = join(dir, "snapshot.dump");
    await decryptToFile(backupFile, plain, key);
    try {
      await db.query("CREATE SCHEMA IF NOT EXISTS public");
    } catch {
      throw fail("Destino do restauro indisponível ou inválido.");
    }
    await runPostgresTool(
      "pg_restore",
      [
        "--format=custom",
        "--exit-on-error",
        "--no-owner",
        "--no-privileges",
        "--single-transaction",
        "--dbname",
        identity.database,
        plain,
      ],
      destination,
    );
    try {
      await quarantineRestoredDatabase(db);
    } catch {
      const cleaned = await failClosed(destination);
      throw fail(
        cleaned
          ? "A restauração não pôde ser colocada em quarentena; o destino descartável foi limpo. Verifique o backup e tente novamente."
          : "A restauração não pôde ser colocada em quarentena e o destino não pôde ser limpo. Não use essa base; descarte-a antes de qualquer acesso.",
      );
    }
    return { database: identity.database, quarantined: true };
  } catch (error) {
    if (error.restorePublic || error?.message?.startsWith("pg_restore"))
      throw error;
    throw fail("Falha ao restaurar o backup no destino descartável.");
  } finally {
    await db?.close().catch(() => {});
    await rm(dir, { recursive: true, force: true });
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  try {
    if (!process.env.BACKUP_KEY_FILE || !process.argv[2])
      throw fail(
        "Uso: BACKUP_KEY_FILE configurado; node scripts/restore-check.mjs backup.enc --confirm; defina RESTORE_DATABASE_URL(_FILE) e DATABASE_URL(_FILE).",
      );
    const destinationUrl = restoreDatabaseUrl();
    const panelUrl = panelDatabaseUrl();
    const sourceUrl = process.env.RESTORE_SOURCE_URL
      ? validateDatabaseUrl(process.env.RESTORE_SOURCE_URL)
      : undefined;
    await restoreBackup(process.argv[2], {
      destinationUrl,
      panelUrl,
      sourceUrl,
      confirm: process.argv.includes("--confirm"),
      key: await readBackupKey(process.env.BACKUP_KEY_FILE),
    });
    console.log(
      "Integridade verificada. Contas e sessões em quarentena; reconciliar identidades antes de ativar.",
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
