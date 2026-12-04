import { spawn } from "node:child_process";
import { existsSync, createWriteStream } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  rm,
  open,
  chmod,
} from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { join, dirname, resolve } from "node:path";
import { randomBytes, createCipheriv } from "node:crypto";
import { pathToFileURL } from "node:url";
import {
  validateDatabaseUrl,
  databaseUrlFromEnv,
  postgresProcessEnv,
} from "../server/database-url.mjs";

const CIPHER_AAD = Buffer.from("corz-backup-v1");

export { postgresProcessEnv };

function toolError(program, error) {
  if (error?.code === "ENOENT")
    return new Error(
      `${program} não encontrado. Instale os clientes PostgreSQL 17 no PATH.`,
    );
  return new Error(`${program} não pôde ser executado.`);
}

// libpq reads the connection from PG* variables, so credentials never appear in
// process arguments or logs. The environment and the pool share the same
// normalized configuration; inherited PG* overrides are removed.
export function spawnPostgresTool(program, args, databaseUrl, stdio = ["ignore", "ignore", "pipe"]) {
  const env = postgresProcessEnv(databaseUrl);
  let child;
  try {
    child = spawn(program, args, {
      env,
      windowsHide: true,
      stdio,
    });
  } catch {
    throw new Error(`${program} não pôde ser executado.`);
  }
  if (child.stderr?.pipe) child.stderr.resume();
  const exit = new Promise((resolveExit, rejectExit) => {
    child.once("error", (error) => rejectExit(toolError(program, error)));
    child.once("close", (code) => resolveExit(code));
  });
  // The caller may be consuming stdout first; avoid an unhandled rejection.
  exit.catch(() => {});
  return { child, exit };
}

// External tool failures stay public: exit status and guidance only. The raw
// stderr may carry connection details, so it is deliberately discarded.
export async function runPostgresTool(program, args, databaseUrl) {
  const { child, exit } = spawnPostgresTool(program, args, databaseUrl);
  try {
    const code = await exit;
    if (code === 0) return;
    throw new Error(
      `${program} falhou (código ${code}). Confira versão do cliente, conectividade e TLS.`,
    );
  } catch (error) {
    if (child.exitCode === null && !child.killed) child.kill();
    throw error;
  }
}

export async function createEncryptedBackup(sourceUrl, destination, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw new Error("Chave de backup exige 32 bytes.");
  const source = validateDatabaseUrl(sourceUrl);
  const output = resolve(destination);
  if (existsSync(output))
    throw new Error("O arquivo de destino já existe. Escolha outro nome.");
  const nonce = randomBytes(12),
    cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(CIPHER_AAD);
  await mkdir(dirname(output), { recursive: true, mode: 0o700 });
  await writeFile(
    output,
    Buffer.concat([Buffer.from("CORZBK01"), nonce, Buffer.alloc(16)]),
    { flag: "wx", mode: 0o600 },
  );
  let created = true;
  let child;
  try {
    // pg_dump streams the custom archive straight into the cipher. No plaintext
    // dump ever touches the filesystem, so an abrupt exit leaves only ciphertext.
    const dump = spawnPostgresTool(
      "pg_dump",
      ["--format=custom", "--no-owner", "--no-privileges", "--no-password"],
      source,
      ["ignore", "pipe", "pipe"],
    );
    child = dump.child;
    const [code] = await Promise.all([
      dump.exit,
      pipeline(
        child.stdout,
        cipher,
        createWriteStream(output, { flags: "r+", start: 36, mode: 0o600 }),
      ),
    ]);
    if (code !== 0)
      throw new Error(
        `pg_dump falhou (código ${code}). Confira versão do cliente, conectividade e TLS.`,
      );
    const file = await open(output, "r+");
    try {
      await file.write(cipher.getAuthTag(), 0, 16, 20);
      await file.sync();
    } finally {
      await file.close();
    }
    await chmod(output, 0o600).catch(() => {});
    return output;
  } catch (error) {
    if (child && child.exitCode === null && !child.killed) child.kill();
    if (created) await rm(output, { force: true });
    throw error;
  }
}

export async function readBackupKey(file) {
  let content;
  try {
    content = await readFile(file, "utf8");
  } catch {
    throw new Error("Não foi possível ler BACKUP_KEY_FILE.");
  }
  return Buffer.from(content.trim(), "base64");
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  const timestamp = new Date()
    .toISOString()
    .replaceAll(":", "-")
    .replaceAll(".", "-");
  try {
    if (!process.env.BACKUP_KEY_FILE || !process.env.BACKUP_DIR)
      throw new Error(
        "Configure BACKUP_DIR externo privado e BACKUP_KEY_FILE independente.",
      );
    const destination = await createEncryptedBackup(
      databaseUrlFromEnv(),
      process.argv[2] || join(process.env.BACKUP_DIR, `corz-${timestamp}.enc`),
      await readBackupKey(process.env.BACKUP_KEY_FILE),
    );
    console.log(`Backup criado: ${destination}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
