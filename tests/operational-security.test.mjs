import test from "node:test";
import assert from "node:assert/strict";
import { scryptSync } from "node:crypto";
import { generate } from "otplib";
import { fixture, activate, password } from "./auth-fixture.mjs";
import { operationalSnapshot } from "../scripts/security-operations.mjs";
import { bootstrapAdmin } from "../scripts/bootstrap-admin.mjs";
import { recoverAdmin } from "../scripts/recover-admin.mjs";
import {
  mkdtempSync,
  readFileSync,
  writeFileSync,
  rmSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../server/db.mjs";
import { createEncryptedBackup } from "../scripts/backup.mjs";
import { restoreBackup } from "../scripts/restore-check.mjs";
import { DatabaseSync } from "node:sqlite";
import { createLimits, delayFailure } from "../server/auth/rate-limit.mjs";

test("progressive delay uses persistent failure count and remains bounded", async (t) => {
  const { db } = await fixture(t),
    delays = [];
  for (let i = 0; i < 5; i++) {
    const count = createLimits(db).hit("password", "fixture:127.0.0.1");
    await delayFailure(count, async (ms) => {
      delays.push(ms);
    });
  }
  assert.deepEqual(delays, [100, 200, 400, 800, 1000]);
  assert.throws(
    () => createLimits(db).check("password", "fixture:127.0.0.1"),
    (e) => e.status === 429,
  );
  await delayFailure(1000000, async (ms) => assert.equal(ms, 1000));
  db.sql.prepare("UPDATE auth_limits SET expires_at=?").run(Date.now() - 1);
  assert.equal(createLimits(db).hit("password", "fixture:127.0.0.1"), 1);
});

test("legacy password rehash is committed only after complete MFA", async (t) => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  const salt = "0123456789abcdef0123456789abcdef";
  const legacy = `scrypt$32768$8$1$${salt}$${scryptSync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }).toString("hex")}`;
  db.sql.prepare("UPDATE users SET password_hash=?,mfa_step=-1").run(legacy);
  await request("/logout", {});
  const login = await request("/login", { username: "admin", password });
  assert.equal(login.status, 200);
  assert.equal(
    db.sql.prepare("SELECT password_hash FROM users").get().password_hash,
    legacy,
  );
  assert.equal(
    (
      await request("/auth/verify", {
        challengeToken: login.data.challengeToken,
        code: await generate({ secret: account.secret }),
      })
    ).status,
    200,
  );
  assert.match(
    db.sql.prepare("SELECT password_hash FROM users").get().password_hash,
    /^scrypt\$32768\$8\$3\$/,
  );
});

test("wrong reauthentication is distinguishable from expired session and preserves access", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  const result = await request("/auth/reauth", {
    password: "wrong",
    code: "123456",
  });
  assert.equal(result.status, 401);
  assert.equal(result.data.code, "AUTH_CREDENTIALS_INVALID");
  assert.equal((await request("/overview")).status, 200);
  db.sql.prepare("DELETE FROM sessions").run();
  const expired = await request("/auth/reauth", { password, code: "123456" });
  assert.equal(expired.status, 401);
  assert.equal(expired.data.code, undefined);
});

test("operational check detects missing backup, failed sync and repeated authentication failures", async (t) => {
  const { db } = await fixture(t);
  const now = Date.now();
  db.setState("sync", {
    lastSuccess: new Date(now).toISOString(),
    lastError: null,
  });
  for (let i = 0; i < 5; i++)
    db.sql
      .prepare(
        "INSERT INTO security_audit(at,action,result,ip,request_id) VALUES(?,'mfa','failure','fixture','fixture')",
      )
      .run(now);
  const result = operationalSnapshot(db.sql, { now });
  assert.equal(result.healthy, false);
  assert.deepEqual(
    result.alerts.map((a) => a.kind),
    ["authentication-failures", "backup-overdue"],
  );
  db.setState("sync", {
    lastSuccess: new Date(now - 6 * 60000).toISOString(),
    lastError: null,
  });
  assert.ok(
    operationalSnapshot(db.sql, { now }).alerts.some(
      (a) => a.kind === "sync-unhealthy",
    ),
  );
});

test("local bootstrap and exceptional recovery issue limited grants and preserve no old access", async (t) => {
  const { db, request } = await fixture(t);
  const invitation = bootstrapAdmin(db, {
    name: "Local Admin",
    username: "local",
  });
  assert.equal(invitation.length, 43);
  assert.throws(() =>
    bootstrapAdmin(db, { name: "Another Admin", username: "another" }),
  );
  assert.equal((await request("/overview")).status, 401);
  const recovered = recoverAdmin(
    db,
    "local",
    "verified identity ticket fixture-123",
  );
  assert.equal(recovered.length, 43);
  assert.equal(
    (await request("/auth/activate", { token: invitation, password })).status,
    401,
  );
  assert.equal(
    db.sql.prepare("SELECT status FROM users").get().status,
    "pending",
  );
  assert.equal((await request("/overview")).status, 401);
});

test("encrypted backup streams roundtrip and rejects tampering without leaving plaintext", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "corz-roundtrip-"));
  const source = join(dir, "source.sqlite"),
    encrypted = join(dir, "corz-test.enc"),
    restored = join(dir, "restored.sqlite");
  const db = openDatabase(source);
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  bootstrapAdmin(db, { name: "Fixture Admin", username: "fixture" });
  const key = Buffer.alloc(32, 7);
  await createEncryptedBackup(source, encrypted, key);
  restoreBackup(encrypted, restored, key);
  const check = openDatabase(restored);
  try {
    assert.equal(
      check.sql.prepare("SELECT status FROM users").get().status,
      "pending",
    );
  } finally {
    check.close();
  }
  const bytes = readFileSync(encrypted);
  bytes[bytes.length - 1] ^= 1;
  writeFileSync(encrypted, bytes);
  const invalid = join(dir, "invalid.sqlite");
  assert.throws(() => restoreBackup(encrypted, invalid, key));
  assert.equal(existsSync(invalid), false);
});

test("legacy schema migration is idempotent and quarantines password-only accounts", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "corz-migration-")),
    path = join(dir, "legacy.sqlite");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const legacy = new DatabaseSync(path);
  legacy.exec(
    "CREATE TABLE users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,username TEXT UNIQUE,password_hash TEXT NOT NULL,role TEXT NOT NULL,created_at TEXT NOT NULL);CREATE TABLE sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,csrf TEXT NOT NULL,expires_at INTEGER NOT NULL);INSERT INTO users VALUES(1,'Legacy Admin','admin','legacyhash','admin','fixture');INSERT INTO sessions VALUES('oldtoken',1,'oldcsrf',9999999999999);",
  );
  legacy.close();
  for (let i = 0; i < 2; i++) {
    const db = openDatabase(path);
    try {
      const row = db.sql.prepare("SELECT * FROM users").get();
      assert.equal(row.status, "pending");
      assert.equal(row.password_hash, "legacyhash");
      assert.equal(
        db.sql.prepare("SELECT COUNT(*) n FROM sessions").get().n,
        0,
      );
      assert.equal(db.sql.prepare("PRAGMA user_version").get().user_version, 2);
    } finally {
      db.close();
    }
  }
});
