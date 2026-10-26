import { createDecipheriv } from "node:crypto";
import {
  readFileSync,
  openSync,
  readSync,
  writeSync,
  closeSync,
  chmodSync,
  existsSync,
  rmSync,
} from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { openDatabase } from "../server/db.mjs";
export function quarantineRestoredDatabase(db) {
  db.tx(() => {
    db.sql.exec(
      "DELETE FROM sessions; DELETE FROM auth_challenges; DELETE FROM recovery_codes; DELETE FROM auth_limits; UPDATE users SET status='pending',mfa_enabled=1,password_hash='recovery-required',mfa_secret=NULL,mfa_step=-1,auth_version=auth_version+1;",
    );
    db.setState("restoreQuarantine", {
      at: new Date().toISOString(),
      identityReconciliationRequired: true,
    });
  });
}
export function restoreBackup(source, destination, key) {
  if (existsSync(destination))
    throw new Error("Destino já existe. Use ambiente isolado.");
  let input,
    output,
    created = false;
  try {
    input = openSync(source, "r");
    const header = Buffer.alloc(36);
    if (
      readSync(input, header, 0, 36, null) !== 36 ||
      header.subarray(0, 8).toString() !== "CORZBK01"
    )
      throw new Error("Formato de backup inválido.");
    const cipher = createDecipheriv("aes-256-gcm", key, header.subarray(8, 20));
    cipher.setAAD(Buffer.from("corz-backup-v1"));
    cipher.setAuthTag(header.subarray(20, 36));
    output = openSync(destination, "wx", 0o600);
    created = true;
    const write = (bytes) => {
      let offset = 0;
      while (offset < bytes.length)
        offset += writeSync(output, bytes, offset, bytes.length - offset);
    };
    const chunk = Buffer.alloc(64 * 1024);
    let count;
    while ((count = readSync(input, chunk, 0, chunk.length, null)) > 0)
      write(cipher.update(chunk.subarray(0, count)));
    write(cipher.final());
  } catch (error) {
    if (created) {
      closeSync(output);
      output = undefined;
      rmSync(destination, { force: true });
    }
    throw error;
  } finally {
    if (input !== undefined) closeSync(input);
    if (output !== undefined) closeSync(output);
  }
  let db;
  try {
    db = openDatabase(destination);
    const check = db.sql.prepare("PRAGMA integrity_check").get();
    if (check.integrity_check !== "ok")
      throw new Error("Integridade inválida.");
    quarantineRestoredDatabase(db);
  } catch (error) {
    db?.close();
    db = null;
    rmSync(destination, { force: true });
    throw error;
  } finally {
    db?.close();
  }
  chmodSync(destination, 0o600);
  return destination;
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  try {
    if (!process.env.BACKUP_KEY_FILE || !process.argv[2] || !process.argv[3])
      throw new Error(
        "Uso: BACKUP_KEY_FILE configurado; node scripts/restore-check.mjs backup.enc destino-isolado.sqlite",
      );
    restoreBackup(
      process.argv[2],
      process.argv[3],
      Buffer.from(
        readFileSync(process.env.BACKUP_KEY_FILE, "utf8").trim(),
        "base64",
      ),
    );
    console.log(
      "Integridade verificada. Todas as contas em quarentena; reconciliar identidades antes de ativar.",
    );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
