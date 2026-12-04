import { spawn } from "node:child_process";
import { existsSync, createReadStream, createWriteStream } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  rm,
  mkdtemp,
  open,
  chmod,
} from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { tmpdir } from "node:os";
import { join, dirname, resolve } from "node:path";
import { randomBytes, createCipheriv } from "node:crypto";
import { pathToFileURL } from "node:url";
import { validateDatabaseUrl, databaseUrlFromEnv } from "../server/database-url.mjs";

const CIPHER_AAD = Buffer.from("corz-backup-v1");

// libpq reads the connection from PG* variables, so credentials never appear in
// process arguments or logs. Values from the URL win over the parent process.
export function postgresProcessEnv(databaseUrl, extra = {}) {
  const source = validateDatabaseUrl(databaseUrl);
  const url = new URL(source);
  const env = { ...process.env, ...extra };
  for (const name of [
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGCONNECT_TIMEOUT",
  ])
    delete env[name];
  env.PGHOST = url.hostname.replace(/^\[|\]$/g, "");
  env.PGPORT = url.port || "5432";
  env.PGDATABASE = decodeURIComponent(url.pathname.replace(/^\//, ""));
  if (url.username) env.PGUSER = decodeURIComponent(url.username);
  if (url.password) env.PGPASSWORD = decodeURIComponent(url.password);
  const parameters = {
    sslmode: "PGSSLMODE",
    sslrootcert: "PGSSLROOTCERT",
    sslcert: "PGSSLCERT",
    sslkey: "PGSSLKEY",
    connect_timeout: "PGCONNECT_TIMEOUT",
  };
  for (const [name, variable] of Object.entries(parameters)) {
    const value = url.searchParams.get(name);
    if (value !== null) env[variable] = value;
  }
  return env;
}

// External tool failures stay public: exit status and guidance only. The raw
// stderr may carry connection details, so it is deliberately discarded.
export function runPostgresTool(program, args, databaseUrl) {
  return new Promise((resolvePromise, reject) => {
    let child;
    try {
      child = spawn(program, args, {
        env: postgresProcessEnv(databaseUrl),
        windowsHide: true,
        stdio: ["ignore", "ignore", "pipe"],
      });
    } catch {
      reject(new Error(`${program} não pôde ser executado.`));
      return;
    }
    // Drain stderr without retaining or echoing it.
    child.stderr?.resume();
    child.on("error", (error) => {
      if (error?.code === "ENOENT")
        reject(
          new Error(
            `${program} não encontrado. Instale os clientes PostgreSQL 17 no PATH.`,
          ),
        );
      else reject(new Error(`${program} não pôde ser executado.`));
    });
    child.on("close", (code) => {
      if (code === 0) resolvePromise();
      else
        reject(
          new Error(
            `${program} falhou (código ${code}). Confira versão do cliente, conectividade e TLS.`,
          ),
        );
    });
  });
}

async function dumpDatabase(databaseUrl, target) {
  await runPostgresTool(
    "pg_dump",
    [
      "--format=custom",
      "--no-owner",
      "--no-privileges",
      "--file",
      target,
    ],
    databaseUrl,
  );
  await chmod(target, 0o600).catch(() => {});
}

export async function createEncryptedBackup(sourceUrl, destination, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw new Error("Chave de backup exige 32 bytes.");
  const source = validateDatabaseUrl(sourceUrl);
  const output = resolve(destination);
  if (existsSync(output))
    throw new Error("O arquivo de destino já existe. Escolha outro nome.");
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-"));
  await chmod(dir, 0o700).catch(() => {});
  let created = false;
  try {
    const plain = join(dir, "snapshot.dump");
    await dumpDatabase(source, plain);
    const nonce = randomBytes(12),
      cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(CIPHER_AAD);
    await mkdir(dirname(output), { recursive: true, mode: 0o700 });
    await writeFile(
      output,
      Buffer.concat([Buffer.from("CORZBK01"), nonce, Buffer.alloc(16)]),
      { flag: "wx", mode: 0o600 },
    );
    created = true;
    await pipeline(
      createReadStream(plain),
      cipher,
      createWriteStream(output, { flags: "r+", start: 36 }),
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
    if (created) await rm(output, { force: true });
    throw error;
  } finally {
    await rm(dir, { recursive: true, force: true });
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
