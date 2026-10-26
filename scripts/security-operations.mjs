// Read-only operational adapter: a scheduler ships output to the approved sink.
import { DatabaseSync } from "node:sqlite";
import { readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export function operationalSnapshot(
  db,
  { backupDir, now = Date.now(), backupMaxHours = 26, syncMaxMinutes = 5 } = {},
) {
  const alerts = [];
  const since = now - 15 * 60000;
  for (const item of db
    .prepare(
      "SELECT action,COUNT(*) count FROM security_audit WHERE at>=? AND result='failure' GROUP BY action HAVING COUNT(*)>=5",
    )
    .all(since))
    alerts.push({ kind: "authentication-failures", ...item });
  for (const item of db
    .prepare(
      "SELECT id,at,action,actor,target FROM security_audit WHERE at>=? AND action IN ('recovery.operational','account.created','account.changed') ORDER BY id",
    )
    .all(since))
    alerts.push({ kind: "account-review", ...item });
  const state = db.prepare("SELECT value FROM state WHERE key='sync'").get();
  const sync = state ? JSON.parse(state.value) : null;
  if (
    !sync?.lastSuccess ||
    now - Date.parse(sync.lastSuccess) > syncMaxMinutes * 60000 ||
    sync.lastError
  )
    alerts.push({ kind: "sync-unhealthy" });
  let latestBackup = null;
  if (backupDir)
    for (const name of readdirSync(backupDir)) {
      if (!/^corz-.*\.enc$/.test(name)) continue;
      const file = statSync(join(backupDir, name));
      if (file.isFile())
        latestBackup = Math.max(latestBackup ?? 0, file.mtimeMs);
    }
  if (!latestBackup || now - latestBackup > backupMaxHours * 3600000)
    alerts.push({ kind: "backup-overdue" });
  return {
    at: new Date(now).toISOString(),
    healthy: alerts.length === 0,
    latestBackup,
    alerts,
  };
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  let db;
  try {
    if (!process.env.DB_PATH) throw new Error("Configure DB_PATH explícito.");
    db = new DatabaseSync(process.env.DB_PATH, { readOnly: true });
    if (process.argv[2] === "export") {
      const after = Number(process.argv[3] ?? 0);
      if (!Number.isSafeInteger(after) || after < 0)
        throw new Error("Cursor inválido.");
      for (const event of db
        .prepare(
          "SELECT * FROM security_audit WHERE id>? ORDER BY id LIMIT 10000",
        )
        .iterate(after))
        console.log(JSON.stringify(event));
    } else if (process.argv[2] === "check") {
      const result = operationalSnapshot(db, {
        backupDir: process.env.BACKUP_DIR,
      });
      console.log(JSON.stringify(result));
      if (!result.healthy) process.exitCode = 2;
    } else
      throw new Error(
        "Uso: security-operations.mjs export [último-id] | check",
      );
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    db?.close();
  }
}
