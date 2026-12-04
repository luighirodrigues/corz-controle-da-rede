import { createDecipheriv, createHash, timingSafeEqual } from "node:crypto";
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { createPostgres } from "../server/postgres.mjs";
import {
  validateDatabaseUrl,
  databaseUrlFromEnv,
  databaseIdentity,
  sameDatabase,
  sameEffectiveDatabase,
  postgresProcessEnv,
} from "../server/database-url.mjs";
import { readBackupKey } from "./backup.mjs";

export { databaseIdentity, sameDatabase };

const CIPHER_AAD = Buffer.from("corz-backup-v1");
const HEADER_SIZE = 36;
// Ciphertext is authenticated and re-verified in deterministic fixed-size
// blocks. Only the header and one SHA-256 digest per block are retained between
// the two passes: no ciphertext buffer, plaintext or temporary file.
const CIPHERTEXT_BLOCK_SIZE = 64 * 1024;
const SYSTEM_DATABASES = new Set(["postgres", "template0", "template1"]);
const QUARANTINE_KEY = "restoreQuarantine";
const READY_MARKER = "CORZ_RESTORE_READY";
const EMPTY_MARKER = "CORZ_RESTORE_TARGET_NOT_EMPTY";

function fail(message) {
  const error = new Error(message);
  error.restorePublic = true;
  return error;
}

function toolError(program, error) {
  const failure =
    error?.code === "ENOENT"
      ? new Error(
          `${program} não encontrado. Instale os clientes PostgreSQL 17 (psql, pg_dump e pg_restore) no PATH.`,
        )
      : new Error(`${program} não pôde ser executado.`);
  failure.restorePublic = true;
  return failure;
}

export async function assertDisposableDestination({
  destinationUrl,
  sourceUrl,
  panelUrl,
  confirm,
} = {}) {
  if (!destinationUrl)
    throw fail(
      "Informe o destino descartável em RESTORE_DATABASE_URL ou RESTORE_DATABASE_URL_FILE.",
    );
  const destinationValue = validateDatabaseUrl(destinationUrl, {
    variable: "RESTORE_DATABASE_URL",
  });
  if (!confirm)
    throw fail(
      "Confirme explicitamente o destino descartável com --confirm antes de restaurar.",
    );
  const identity = databaseIdentity(destinationValue);
  if (SYSTEM_DATABASES.has(identity.database.toLowerCase()))
    throw fail("O destino do restauro não pode ser uma base de sistema.");
  // Compare the effective endpoint, not the textual URL: loopback aliases,
  // trailing dots and hostnames resolving to the same address are refused.
  if (panelUrl && (await sameEffectiveDatabase(identity, databaseIdentity(panelUrl))))
    throw fail("O destino do restauro é o banco do painel em uso.");
  if (sourceUrl && (await sameEffectiveDatabase(identity, databaseIdentity(sourceUrl))))
    throw fail("O destino do restauro é igual à origem do backup.");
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
    return validateDatabaseUrl(value, { variable: "RESTORE_DATABASE_URL" });
  }
  return validateDatabaseUrl(env.RESTORE_DATABASE_URL, {
    variable: "RESTORE_DATABASE_URL",
  });
}

export function panelDatabaseUrl(env = process.env) {
  if (!env.DATABASE_URL_FILE && !env.DATABASE_URL)
    throw fail(
      "Configure DATABASE_URL ou DATABASE_URL_FILE para provar que o destino não é a conexão ativa.",
    );
  return databaseUrlFromEnv(env);
}

// A backup drill normally restores the panel's own backup. RESTORE_SOURCE_URL is
// only for a backup produced by another database and must be explicit.
export function restoreSourceUrl(env = process.env, panelUrl) {
  if (env.RESTORE_SOURCE_URL)
    return validateDatabaseUrl(env.RESTORE_SOURCE_URL, {
      variable: "RESTORE_SOURCE_URL",
    });
  return panelUrl ?? panelDatabaseUrl(env);
}

// Scope follows what this product can create: relations, functions, user
// types, extensions, large objects and user schemas. Exotic catalogs (event
// triggers, publications, FDW, operators) are intentionally out of scope for a
// restore drill into a freshly created dedicated database.
const EMPTY_CHECK_SQL = `
BEGIN;
DO $corz$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('corz:restore-empty:' || current_database()));
  IF EXISTS (
    SELECT 1 FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r','p','v','m','f','S')
       AND n.nspname NOT IN ('pg_catalog','information_schema')
       AND n.nspname NOT LIKE 'pg_toast%'
       AND n.nspname NOT LIKE 'pg_temp_%'
    UNION ALL
    SELECT 1 FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname NOT IN ('pg_catalog','information_schema')
       AND n.nspname NOT LIKE 'pg_toast%'
       AND n.nspname NOT LIKE 'pg_temp_%'
    UNION ALL
    SELECT 1 FROM pg_type t
      JOIN pg_namespace n ON n.oid = t.typnamespace
     WHERE t.typtype IN ('c','d','e','r','m')
       AND n.nspname NOT IN ('pg_catalog','information_schema')
       AND n.nspname NOT LIKE 'pg_toast%'
       AND n.nspname NOT LIKE 'pg_temp_%'
    UNION ALL
    SELECT 1 FROM pg_extension e
     WHERE e.extname <> 'plpgsql'
    UNION ALL
    SELECT 1 FROM pg_largeobject_metadata
    UNION ALL
    SELECT 1 FROM pg_namespace n
     WHERE n.nspname NOT IN ('pg_catalog','information_schema','public')
       AND n.nspname NOT LIKE 'pg_toast%'
       AND n.nspname NOT LIKE 'pg_temp_%'
  ) THEN
    RAISE EXCEPTION '${EMPTY_MARKER}';
  END IF;
END
$corz$;
\\echo ${READY_MARKER}
`;

const QUARANTINE_SQL = `
SET LOCAL search_path = public;
DELETE FROM sessions;
DELETE FROM auth_challenges;
DELETE FROM recovery_codes;
DELETE FROM auth_limits;
UPDATE users SET status='pending',mfa_enabled=1,password_hash='recovery-required',mfa_secret=NULL,mfa_step=-1,auth_version=auth_version+1;
INSERT INTO state(key,value) VALUES(
  '${QUARANTINE_KEY}',
  jsonb_build_object(
    'at',
    to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'identityReconciliationRequired',
    true
  )
) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
COMMIT;
`;

function startPsql(databaseUrl) {
  const env = postgresProcessEnv(databaseUrl);
  let child;
  try {
    child = spawn("psql", ["-X", "-q", "-w", "-v", "ON_ERROR_STOP=1"], {
      env,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch {
    throw toolError("psql");
  }
  child.stdin.on("error", () => {});
  child.stdout.on("error", () => {});
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    if (stderr.length < 8192) stderr += chunk.slice(0, 8192 - stderr.length);
  });
  const exit = new Promise((resolveExit, rejectExit) => {
    child.once("error", (error) => rejectExit(toolError("psql", error)));
    child.once("close", (code) => resolveExit(code));
  });
  exit.catch(() => {});
  return { child, exit, stderr: () => stderr };
}

function waitForReady(psql) {
  return new Promise((resolveReady, rejectReady) => {
    let output = "";
    const cleanup = () => {
      psql.child.stdout.removeListener("data", onData);
      psql.child.removeListener("close", onClose);
      psql.child.removeListener("error", onError);
    };
    const onData = (chunk) => {
      output += chunk.toString("utf8");
      if (!output.includes(READY_MARKER)) return;
      cleanup();
      psql.child.stdout.resume();
      resolveReady();
    };
    const onClose = () => {
      cleanup();
      if (psql.stderr().includes(EMPTY_MARKER))
        rejectReady(
          fail(
            "O destino do restauro não está vazio. Use uma base descartável recém-criada.",
          ),
        );
      else
        rejectReady(fail("Destino do restauro indisponível ou inválido."));
    };
    const onError = (error) => {
      cleanup();
      rejectReady(error);
    };
    psql.child.stdout.on("data", onData);
    psql.child.once("close", onClose);
    psql.child.once("error", onError);
  });
}

async function openBackup(source) {
  try {
    return await open(source, "r");
  } catch {
    throw fail("O arquivo de backup não existe.");
  }
}

// FileHandle.read may return a short read. Read exactly `length` bytes, or stop
// at EOF so callers can distinguish a truncated file from a complete one.
async function readFully(handle, buffer, length, position) {
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(
      buffer,
      offset,
      length - offset,
      position + offset,
    );
    if (bytesRead === 0) break;
    offset += bytesRead;
  }
  return offset;
}

function backupChanged() {
  return fail(
    "O backup mudou durante a restauração; nenhuma alteração foi confirmada.",
  );
}

function abortRestore() {
  const error = new Error("A restauração foi interrompida.");
  error.name = "AbortError";
  return error;
}

function authenticateBackupCryptoError() {
  return fail(
    "Não foi possível decifrar o backup. Verifique a chave e a integridade do arquivo.",
  );
}

// First pass: validate the complete AES-256-GCM envelope (including final()) and
// retain only the authenticated header, the ciphertext length and one SHA-256
// digest per deterministic block. Hashes are returned only after final()
// succeeds, so callers cannot use them before the tag is proven.
export async function authenticateBackup(source, key) {
  const handle = await openBackup(source);
  try {
    const { size } = await handle.stat();
    if (!Number.isSafeInteger(size) || size < HEADER_SIZE)
      throw fail("Formato de backup inválido.");
    const header = Buffer.alloc(HEADER_SIZE);
    if ((await readFully(handle, header, HEADER_SIZE, 0)) !== HEADER_SIZE)
      throw fail("Formato de backup inválido.");
    if (header.subarray(0, 8).toString() !== "CORZBK01")
      throw fail("Formato de backup inválido.");

    const ciphertextLength = size - HEADER_SIZE;
    const blockHashes = [];
    const block = Buffer.allocUnsafe(CIPHERTEXT_BLOCK_SIZE);
    let position = HEADER_SIZE;
    let remaining = ciphertextLength;
    try {
      const decipher = createDecipheriv(
        "aes-256-gcm",
        key,
        header.subarray(8, 20),
      );
      decipher.setAAD(CIPHER_AAD);
      decipher.setAuthTag(header.subarray(20, 36));
      while (remaining > 0) {
        const length = Math.min(CIPHERTEXT_BLOCK_SIZE, remaining);
        if ((await readFully(handle, block, length, position)) !== length)
          throw fail("Formato de backup inválido.");
        const chunk = block.subarray(0, length);
        blockHashes.push(createHash("sha256").update(chunk).digest());
        // The plaintext is deliberately discarded: only the authentication is
        // performed here.
        decipher.update(chunk);
        position += length;
        remaining -= length;
      }
      decipher.final();
    } catch (error) {
      if (error.restorePublic) throw error;
      throw authenticateBackupCryptoError();
    }
    return {
      header: Buffer.from(header),
      ciphertextLength,
      blockHashes,
    };
  } finally {
    await handle.close().catch(() => {});
  }
}

// Second pass: before a chunk reaches the decipher (and therefore pg_restore),
// compare the header, the exact length, and the SHA-256 digest of every block
// against the snapshot authenticated in the first pass. A replaced or in-place
// modified file fails on the first divergent block and emits nothing past it.
export async function* verifiedBackupChunks(
  source,
  snapshot,
  key,
  { signal } = {},
) {
  if (
    !snapshot ||
    !Buffer.isBuffer(snapshot.header) ||
    snapshot.header.length !== HEADER_SIZE ||
    !Number.isSafeInteger(snapshot.ciphertextLength) ||
    snapshot.ciphertextLength < 0 ||
    !Array.isArray(snapshot.blockHashes) ||
    snapshot.blockHashes.length !==
      Math.ceil(snapshot.ciphertextLength / CIPHERTEXT_BLOCK_SIZE)
  )
    throw fail("Snapshot de backup inválido.");

  const handle = await openBackup(source);
  try {
    if (signal?.aborted) throw abortRestore();
    const header = Buffer.alloc(HEADER_SIZE);
    if (
      (await readFully(handle, header, HEADER_SIZE, 0)) !== HEADER_SIZE ||
      !header.equals(snapshot.header)
    )
      throw backupChanged();
    const { size } = await handle.stat();
    if (size !== HEADER_SIZE + snapshot.ciphertextLength) throw backupChanged();

    const decipher = createDecipheriv(
      "aes-256-gcm",
      key,
      snapshot.header.subarray(8, 20),
    );
    decipher.setAAD(CIPHER_AAD);
    decipher.setAuthTag(snapshot.header.subarray(20, 36));
    const block = Buffer.allocUnsafe(CIPHERTEXT_BLOCK_SIZE);
    let position = HEADER_SIZE;
    let remaining = snapshot.ciphertextLength;
    for (let index = 0; index < snapshot.blockHashes.length; index += 1) {
      if (signal?.aborted) throw abortRestore();
      const length = Math.min(CIPHERTEXT_BLOCK_SIZE, remaining);
      if ((await readFully(handle, block, length, position)) !== length)
        throw backupChanged();
      const chunk = block.subarray(0, length);
      const digest = createHash("sha256").update(chunk).digest();
      const expected = snapshot.blockHashes[index];
      if (
        !Buffer.isBuffer(expected) ||
        expected.length !== digest.length ||
        !timingSafeEqual(digest, expected)
      )
        throw backupChanged();
      // Only bytes proven identical to the authenticated snapshot are decrypted
      // and yielded to the caller.
      const plaintext = decipher.update(chunk);
      position += length;
      remaining -= length;
      if (plaintext.length) yield plaintext;
    }
    // Re-read beyond the expected end: a file that grew after the snapshot has
    // extra bytes and is refused before pg_restore receives any tail.
    const extra = Buffer.alloc(1);
    if ((await readFully(handle, extra, 1, position)) !== 0)
      throw backupChanged();
    const tail = decipher.final();
    if (tail.length) yield tail;
  } finally {
    await handle.close().catch(() => {});
  }
}

async function verifyQuarantine(databaseUrl) {
  let db;
  try {
    db = createPostgres({
      databaseUrl,
      applicationName: "corz-restore-verify",
    });
    const { rows } = await db.query(
      "SELECT EXISTS(SELECT 1 FROM state WHERE key=$1) AS quarantined, (SELECT count(*) FROM sessions)::int AS sessions",
      [QUARANTINE_KEY],
    );
    return rows[0]?.quarantined === true && Number(rows[0]?.sessions) === 0;
  } catch {
    return false;
  } finally {
    await db?.close().catch(() => {});
  }
}

async function restoreInTransaction({
  databaseUrl,
  backupFile,
  key,
  snapshot,
  identity,
}) {
  const psql = startPsql(databaseUrl);
  let restoreProcess;
  let commitAttempted = false;
  let failure;

  // If psql dies mid-restore, abort the decrypt stream instead of blocking on
  // backpressure from a dead destination.
  const abort = new AbortController();
  psql.exit.then(
    () => {
      if (!commitAttempted) abort.abort();
    },
    () => abort.abort(),
  );

  try {
    psql.child.stdin.write(EMPTY_CHECK_SQL);
    await waitForReady(psql);

    try {
      restoreProcess = spawn(
        "pg_restore",
        [
          "--format=custom",
          "--no-owner",
          "--no-privileges",
          "--exit-on-error",
          "--no-password",
          "-f",
          "-",
        ],
        {
          env: postgresProcessEnv(databaseUrl),
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe"],
        },
      );
    } catch {
      throw toolError("pg_restore");
    }
    restoreProcess.stdin.on("error", () => {});
    restoreProcess.stdout.on("error", () => {});
    restoreProcess.stderr.resume();
    const restoreExit = new Promise((resolveExit, rejectExit) => {
      restoreProcess.once("error", (error) =>
        rejectExit(toolError("pg_restore", error)),
      );
      restoreProcess.once("close", (code) => resolveExit(code));
    });
    let restoreFailure;
    restoreExit.catch((error) => {
      restoreFailure = error;
    });

    // pg_restore writes SQL to stdout; psql applies it inside the transaction
    // that already holds the empty-check lock.
    restoreProcess.stdout.pipe(psql.child.stdin, { end: false });

    try {
      // The readable only yields blocks already matched against the snapshot
      // authenticated in the first pass; a divergence throws before its bytes
      // are decrypted or written to pg_restore.
      await pipeline(
        Readable.from(verifiedBackupChunks(backupFile, snapshot, key), {
          objectMode: false,
        }),
        restoreProcess.stdin,
        { signal: abort.signal },
      );
    } catch (error) {
      if (error.restorePublic) throw error;
      if (restoreFailure) throw restoreFailure;
      throw fail(
        "Falha ao gerar a restauração com pg_restore; nenhuma alteração foi confirmada.",
      );
    }
    const code = await restoreExit;
    if (code !== 0)
      throw fail(
        "Falha ao gerar a restauração com pg_restore; nenhuma alteração foi confirmada.",
      );

    commitAttempted = true;
    psql.child.stdin.end(QUARANTINE_SQL);
  } catch (error) {
    failure = error;
  } finally {
    if (!commitAttempted) {
      // Never send COMMIT after a failed generation: close psql so PostgreSQL
      // aborts the open transaction. No DROP SCHEMA cleanup is involved.
      psql.child.stdin.destroy();
      if (
        restoreProcess &&
        restoreProcess.exitCode === null &&
        !restoreProcess.killed
      )
        restoreProcess.kill();
      if (psql.child.exitCode === null) psql.child.kill();
    }
    await psql.exit.catch(() => {});
  }

  if (commitAttempted) {
    // A lost COMMIT acknowledgement is resolved by reading the destination:
    // success is reported only when quarantine is actually visible.
    if (await verifyQuarantine(databaseUrl))
      return { database: identity.database, quarantined: true };
    throw fail(
      "A restauração não pôde ser colocada em quarentena; nenhuma alteração foi confirmada.",
    );
  }
  throw failure ?? fail("Falha ao restaurar o backup no destino descartável.");
}

async function validatedDestination({
  destinationUrl,
  sourceUrl,
  panelUrl,
  confirm,
}) {
  if (!panelUrl)
    throw fail(
      "Configure DATABASE_URL ou DATABASE_URL_FILE para provar que o destino não é a conexão ativa.",
    );
  // A backup from another database must say so; the panel is the default origin.
  const effectiveSource = sourceUrl ?? panelUrl;
  const identity = await assertDisposableDestination({
    destinationUrl,
    sourceUrl: effectiveSource,
    panelUrl,
    confirm,
  });
  const destination = validateDatabaseUrl(destinationUrl, {
    variable: "RESTORE_DATABASE_URL",
  });
  return { identity, destination };
}

export async function restoreBackup(
  backupFile,
  { destinationUrl, sourceUrl, panelUrl, key, confirm } = {},
) {
  if (!existsSync(backupFile)) throw fail("O arquivo de backup não existe.");
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw fail("Chave de backup exige 32 bytes.");
  const { identity, destination } = await validatedDestination({
    destinationUrl,
    sourceUrl,
    panelUrl,
    confirm,
  });
  const snapshot = await authenticateBackup(backupFile, key);
  return restoreInTransaction({
    databaseUrl: destination,
    backupFile,
    key,
    snapshot,
    identity,
  });
}

// Separated so a test can authenticate one file and then replace it before the
// second pass, proving the verifier refuses diverging bytes. It enforces the
// same destination guard as restoreBackup.
export async function restoreAuthenticatedBackup(
  backupFile,
  snapshot,
  { destinationUrl, sourceUrl, panelUrl, key, confirm } = {},
) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw fail("Chave de backup exige 32 bytes.");
  const { identity, destination } = await validatedDestination({
    destinationUrl,
    sourceUrl,
    panelUrl,
    confirm,
  });
  return restoreInTransaction({
    databaseUrl: destination,
    backupFile,
    key,
    snapshot,
    identity,
  });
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
    const sourceUrl = restoreSourceUrl(process.env, panelUrl);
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
