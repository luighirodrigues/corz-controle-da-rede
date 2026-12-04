// Read-only operational adapter: a scheduler ships output to the approved sink.
import { databaseUrlFromEnv } from "../server/database-url.mjs";
import { createPostgres } from "../server/postgres.mjs";
import { readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export async function operationalSnapshot(
  db,
  { backupDir, now = Date.now(), backupMaxHours = 26, syncMaxMinutes = 5 } = {},
) {
  const alerts = [];
  const since = now - 15 * 60000;
  for (const item of (
    await db.query(
      "SELECT action,COUNT(*)::int count FROM security_audit WHERE at>=$1 AND result='failure' GROUP BY action HAVING COUNT(*)>=5",
      [since],
    )
  ).rows)
    alerts.push({ kind: "authentication-failures", ...item });
  for (const item of (
    await db.query(
      "SELECT id,at,action,actor,target FROM security_audit WHERE at>=$1 AND action IN ('recovery.operational','account.created','account.changed') ORDER BY id",
      [since],
    )
  ).rows)
    alerts.push({ kind: "account-review", ...item, at: Number(item.at) });
  const {
    rows: [state],
  } = await db.query("SELECT value FROM state WHERE key='sync'");
  const sync = state ? state.value : null;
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
    if (!process.env.DATABASE_URL && !process.env.DATABASE_URL_FILE)
      throw new Error("Configure DATABASE_URL explícito.");
    db = createPostgres({ databaseUrl: databaseUrlFromEnv() });
    if (process.argv[2] === "export") {
      const after = Number(process.argv[3] ?? 0);
      if (!Number.isSafeInteger(after) || after < 0)
        throw new Error("Cursor inválido.");
      const { rows } = await db.query(
        "SELECT * FROM security_audit WHERE id>$1 ORDER BY id LIMIT 10000",
        [after],
      );
      for (const event of rows)
        console.log(JSON.stringify({ ...event, at: Number(event.at) }));
    } else if (process.argv[2] === "check") {
      const result = await operationalSnapshot(db, {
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
    await db?.close();
  }
}
