import test from "node:test";
import assert from "node:assert/strict";
import { generate } from "otplib";
import { fixture, password } from "./auth-fixture.mjs";
import { migrateSecurity } from "../server/migrations/security.mjs";
import { recoverAdmin } from "../scripts/recover-admin.mjs";
const setup = (request) =>
  request("/setup", {
    name: "Optional Admin",
    username: "admin",
    password,
    token: "fixture-setup-token-long-enough",
  });
test("new accounts login with password and can reauthenticate without MFA", async (t) => {
  const { request } = await fixture(t);
  const result = await setup(request);
  assert.equal(result.data.user?.mfaEnabled, false);
  assert.equal((await request("/auth/reauth", { password })).status, 200);
  assert.equal((await request("/auth/recovery-codes", {})).status, 400);
  await request("/logout", {});
  assert.equal(
    (await request("/login", { username: "admin", password })).data.user
      ?.mfaEnabled,
    false,
  );
});
test("optional enrollment requires password, remains disabled until confirmed, cancels and expires safely", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  assert.equal((await request("/auth/mfa/enable", {})).status, 401);
  const first = await request("/auth/mfa/enable", { password });
  assert.equal(first.status, 200);
  assert.equal((await request("/session")).data.user.mfaEnabled, false);
  assert.equal(
    (
      await request("/auth/enroll", {
        challengeToken: first.data.challengeToken,
        code: await generate({ secret: first.data.secret }),
      })
    ).status,
    401,
  );
  await request("/auth/mfa/cancel", {});
  assert.equal(
    (
      await request("/auth/mfa/confirm", {
        challengeToken: first.data.challengeToken,
        code: await generate({ secret: first.data.secret }),
      })
    ).status,
    401,
  );
  const second = await request("/auth/mfa/enable", { password });
  db.sql.prepare("UPDATE auth_challenges SET expires_at=0").run();
  assert.equal(
    (
      await request("/auth/mfa/confirm", {
        challengeToken: second.data.challengeToken,
        code: await generate({ secret: second.data.secret }),
      })
    ).status,
    401,
  );
  assert.equal((await request("/overview")).status, 200);
});
test("confirmation rotates sessions and disable requires fresh password and unreplayed TOTP", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  const enable = await request("/auth/mfa/enable", { password });
  const result = await request("/auth/mfa/confirm", {
    challengeToken: enable.data.challengeToken,
    code: await generate({ secret: enable.data.secret }),
  });
  assert.equal(result.status, 200);
  assert.equal(result.data.user.mfaEnabled, true);
  assert.equal(result.data.recoveryCodes.length, 10);
  assert.equal((await request("/auth/mfa/disable", {})).status, 401);
  assert.equal(
    (
      await request("/auth/mfa/disable", {
        password,
        code: await generate({ secret: enable.data.secret }),
      })
    ).status,
    401,
  );
  db.sql.prepare("UPDATE users SET mfa_step=-1").run();
  assert.equal(
    (
      await request("/auth/mfa/disable", {
        password,
        code: await generate({ secret: enable.data.secret }),
      })
    ).status,
    200,
  );
  assert.equal((await request("/overview")).status, 401);
  assert.equal(
    db.sql.prepare("SELECT COUNT(*) n FROM recovery_codes").get().n,
    0,
  );
  assert.equal(
    (await request("/login", { username: "admin", password })).data.user
      .mfaEnabled,
    false,
  );
});
test("enabled missing seed and pending accounts fail closed; generic PATCH cannot toggle MFA", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  assert.equal(
    (
      await request(
        "/users/1",
        {
          name: "Optional Admin",
          username: "admin",
          role: "admin",
          mfaEnabled: true,
        },
        "PATCH",
      )
    ).status,
    400,
  );
  db.sql.prepare("UPDATE users SET mfa_enabled=1,mfa_secret=NULL").run();
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
  db.sql.prepare("UPDATE users SET mfa_enabled=0,status='pending'").run();
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
});

test("v1 migration preserves confirmed and pending MFA policy idempotently", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  db.sql.exec(
    "ALTER TABLE users DROP COLUMN mfa_enabled; PRAGMA user_version=1; UPDATE users SET mfa_secret='encrypted-existing-factor'; INSERT INTO users(name,username,password_hash,role,created_at,status) VALUES('Recovery Pending','recovering','valid-password-hash','viewer','fixture','pending'); INSERT INTO users(name,username,password_hash,role,created_at,status) VALUES('New Invite','invited','pending','viewer','fixture','pending');",
  );
  migrateSecurity(db.sql);
  migrateSecurity(db.sql);
  assert.deepEqual(
    db.sql
      .prepare(
        "SELECT username,mfa_enabled,status,mfa_secret FROM users ORDER BY id",
      )
      .all()
      .map((r) => ({ ...r })),
    [
      {
        username: "admin",
        mfa_enabled: 1,
        status: "active",
        mfa_secret: "encrypted-existing-factor",
      },
      {
        username: "recovering",
        mfa_enabled: 1,
        status: "pending",
        mfa_secret: null,
      },
      {
        username: "invited",
        mfa_enabled: 0,
        status: "pending",
        mfa_secret: null,
      },
    ],
  );
  assert.equal(db.sql.prepare("PRAGMA user_version").get().user_version, 2);
});

test("operational recovery preserves optional MFA policy and requires a new invitation", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  const invite = recoverAdmin(
    db,
    "admin",
    "Identity verified locally ticket fixture-91",
  );
  assert.equal((await request("/overview")).status, 401);
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
  assert.equal(
    db.sql.prepare("SELECT mfa_enabled FROM users").get().mfa_enabled,
    0,
  );
  const activated = await request("/auth/activate", {
    token: invite,
    password,
  });
  assert.equal(activated.data.user.mfaEnabled, false);
  assert.equal((await request("/overview")).status, 200);
});
