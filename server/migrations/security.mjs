// Old accounts deliberately become pending. No legacy password-only sessions survive.
export function migrateSecurity(sql) {
  sql.exec("BEGIN IMMEDIATE");
  try {
    const version = sql.prepare("PRAGMA user_version").get().user_version;
    if (version < 1) {
      for (const definition of [
        "status TEXT NOT NULL DEFAULT 'pending'",
        "auth_version INTEGER NOT NULL DEFAULT 1",
        "credentials_at INTEGER NOT NULL DEFAULT 0",
        "mfa_secret TEXT",
        "mfa_step INTEGER NOT NULL DEFAULT -1",
      ]) {
        sql.exec(`ALTER TABLE users ADD COLUMN ${definition}`);
      }
      sql.exec(`DELETE FROM sessions; ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0; ALTER TABLE sessions ADD COLUMN activity_at INTEGER NOT NULL DEFAULT 0; ALTER TABLE sessions ADD COLUMN strong_at INTEGER NOT NULL DEFAULT 0; ALTER TABLE sessions ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0;
 CREATE TABLE auth_challenges(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,purpose TEXT NOT NULL,expires_at INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,auth_version INTEGER NOT NULL,payload TEXT,consumed INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX challenge_expiry ON auth_challenges(expires_at);
 CREATE TABLE recovery_codes(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE);
 CREATE TABLE auth_limits(key TEXT PRIMARY KEY,count INTEGER NOT NULL,expires_at INTEGER NOT NULL);
 CREATE TABLE security_audit(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,actor INTEGER,target INTEGER,action TEXT NOT NULL,result TEXT NOT NULL,ip TEXT NOT NULL,request_id TEXT NOT NULL);
 PRAGMA user_version=1;`);
    }
    if (version < 2) {
      sql.exec(
        `ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK(mfa_enabled IN (0,1));`,
      );
      // Version 1 required MFA for active/disabled accounts, including missing
      // seeds, and for enrollment/recovery already in progress. Version 0 had
      // no MFA; its accounts were just quarantined above and stay pending.
      if (version === 1) {
        sql.exec(
          `UPDATE users SET mfa_enabled=1 WHERE status IN ('active','disabled') OR mfa_secret IS NOT NULL OR (status='pending' AND password_hash NOT IN ('pending','recovery-required'));`,
        );
      }
      sql.exec("PRAGMA user_version=2;");
    }
    sql.exec("COMMIT");
  } catch (error) {
    sql.exec("ROLLBACK");
    throw error;
  }
}
