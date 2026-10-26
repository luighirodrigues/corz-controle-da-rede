import { DatabaseSync, backup } from "node:sqlite";
import { existsSync, createReadStream, createWriteStream } from "node:fs";
import {
  mkdir,
  readFile,
  writeFile,
  rm,
  mkdtemp,
  open,
} from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes, createCipheriv } from "node:crypto";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export async function createBackup(source, destination) {
  const input = resolve(source);
  const output = resolve(destination);
  if (input.toLowerCase() === output.toLowerCase())
    throw new Error("O destino deve ser diferente do banco em uso.");
  if (!existsSync(input)) throw new Error("O banco de origem não existe.");
  if (existsSync(output))
    throw new Error("O arquivo de destino já existe. Escolha outro nome.");
  await mkdir(dirname(output), { recursive: true });
  const database = new DatabaseSync(input, { readOnly: true });
  try {
    await backup(database, output);
  } finally {
    database.close();
  }
  return output;
}

export async function createEncryptedBackup(source, destination, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32)
    throw new Error("Chave de backup exige 32 bytes.");
  const dir = await mkdtemp(join(tmpdir(), "corz-backup-"));
  let created = false;
  try {
    const plain = await createBackup(source, join(dir, "snapshot.sqlite")),
      nonce = randomBytes(12),
      cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from("corz-backup-v1"));
    await mkdir(dirname(resolve(destination)), {
      recursive: true,
      mode: 0o700,
    });
    await writeFile(
      destination,
      Buffer.concat([Buffer.from("CORZBK01"), nonce, Buffer.alloc(16)]),
      { flag: "wx", mode: 0o600 },
    );
    created = true;
    await pipeline(
      createReadStream(plain),
      cipher,
      createWriteStream(destination, { flags: "r+", start: 36 }),
    );
    const output = await open(destination, "r+");
    try {
      await output.write(cipher.getAuthTag(), 0, 16, 20);
      await output.sync();
    } finally {
      await output.close();
    }
    return resolve(destination);
  } catch (error) {
    if (created) await rm(destination, { force: true });
    throw error;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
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
    if (
      !process.env.DB_PATH ||
      !process.env.BACKUP_KEY_FILE ||
      !process.env.BACKUP_DIR
    )
      throw new Error(
        "Configure DB_PATH, BACKUP_DIR externo privado e BACKUP_KEY_FILE.",
      );
    const destination = await createEncryptedBackup(
      process.env.DB_PATH,
      process.argv[2] || join(process.env.BACKUP_DIR, `corz-${timestamp}.enc`),
      Buffer.from(
        (await readFile(process.env.BACKUP_KEY_FILE, "utf8")).trim(),
        "base64",
      ),
    );
    console.log(`Backup criado: ${destination}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
