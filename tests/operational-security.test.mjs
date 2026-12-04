import test from "node:test";
import assert from "node:assert/strict";
import { scryptSync } from "node:crypto";
import { generate } from "otplib";
import { fixture, activate, password } from "./auth-fixture.mjs";
import { operationalSnapshot } from "../scripts/security-operations.mjs";
import { bootstrapAdmin } from "../scripts/bootstrap-admin.mjs";
import { recoverAdmin } from "../scripts/recover-admin.mjs";
import { createLimits, delayFailure } from "../server/auth/rate-limit.mjs";

test("progressive delay uses persistent failure count and remains bounded", async (t) => {
  const { db } = await fixture(t),
    delays = [];
  for (let i = 0; i < 5; i++) {
    const count = await createLimits(db).hit(
      "password",
      "fixture:127.0.0.1",
    );
    await delayFailure(count, async (ms) => {
      delays.push(ms);
    });
  }
  assert.deepEqual(delays, [100, 200, 400, 800, 1000]);
  await assert.rejects(
    () => createLimits(db).check("password", "fixture:127.0.0.1"),
    (e) => e.status === 429,
  );
  await delayFailure(1000000, async (ms) => assert.equal(ms, 1000));
  await db.query("UPDATE auth_limits SET expires_at=$1", [Date.now() - 1]);
  assert.equal(
    await createLimits(db).hit("password", "fixture:127.0.0.1"),
    1,
  );
});

test("legacy password rehash is committed only after complete MFA", async (t) => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  const salt = "0123456789abcdef0123456789abcdef";
  const legacy = `scrypt$32768$8$1$${salt}$${scryptSync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }).toString("hex")}`;
  await db.query("UPDATE users SET password_hash=$1,mfa_step=-1", [legacy]);
  await request("/logout", {});
  const login = await request("/login", { username: "admin", password });
  assert.equal(login.status, 200);
  assert.equal(
    (await db.query("SELECT password_hash FROM users")).rows[0].password_hash,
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
    (await db.query("SELECT password_hash FROM users")).rows[0].password_hash,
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
  await db.query("DELETE FROM sessions");
  const expired = await request("/auth/reauth", { password, code: "123456" });
  assert.equal(expired.status, 401);
  assert.equal(expired.data.code, undefined);
});

test("operational check detects missing backup, failed sync and repeated authentication failures", async (t) => {
  const { db } = await fixture(t);
  const now = Date.now();
  const setSync = (value) =>
    db.query(
      "INSERT INTO state(key,value) VALUES($1,$2::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
      ["sync", JSON.stringify(value)],
    );
  await setSync({ lastSuccess: new Date(now).toISOString(), lastError: null });
  for (let i = 0; i < 5; i++)
    await db.query(
      "INSERT INTO security_audit(at,action,result,ip,request_id) VALUES($1,'mfa','failure','fixture','fixture')",
      [now],
    );
  const result = await operationalSnapshot(db, { now });
  assert.equal(result.healthy, false);
  assert.deepEqual(
    result.alerts.map((a) => a.kind),
    ["authentication-failures", "backup-overdue"],
  );
  await setSync({
    lastSuccess: new Date(now - 6 * 60000).toISOString(),
    lastError: null,
  });
  assert.ok(
    (await operationalSnapshot(db, { now })).alerts.some(
      (a) => a.kind === "sync-unhealthy",
    ),
  );
});

test("local bootstrap and exceptional recovery issue limited grants and preserve no old access", async (t) => {
  const { db, request } = await fixture(t);
  const invitation = await bootstrapAdmin(db, {
    name: "Local Admin",
    username: "local",
  });
  assert.equal(invitation.length, 43);
  await assert.rejects(() =>
    bootstrapAdmin(db, { name: "Another Admin", username: "another" }),
  );
  assert.equal((await request("/overview")).status, 401);
  const recovered = await recoverAdmin(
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
    (await db.query("SELECT status FROM users")).rows[0].status,
    "pending",
  );
  assert.equal((await request("/overview")).status, 401);
});
