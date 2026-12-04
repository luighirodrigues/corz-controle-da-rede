import test from "node:test";
import assert from "node:assert/strict";
import { generate } from "otplib";
import { fixture, password } from "./auth-fixture.mjs";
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
  await db.query("UPDATE auth_challenges SET expires_at=0");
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
  await db.query("UPDATE users SET mfa_step=-1");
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
    (await db.query("SELECT COUNT(*)::int n FROM recovery_codes")).rows[0].n,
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
  await db.query("UPDATE users SET mfa_enabled=1,mfa_secret=NULL");
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
  await db.query("UPDATE users SET mfa_enabled=0,status='pending'");
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
});
test("initial PostgreSQL schema keeps invitations pending and optional MFA disabled", async (t) => {
  const { request, db } = await fixture(t);
  const row = (
    await db.query(
      "INSERT INTO users(name,username,password_hash,role,created_at) VALUES($1,$2,'pending','viewer',$3) RETURNING *",
      ["Invited Reader", "invited", new Date().toISOString()],
    )
  ).rows[0];
  assert.equal(row.status, "pending");
  assert.equal(row.mfa_enabled, 0);
  assert.equal(row.auth_version, 1);
  assert.equal(
    (await request("/login", { username: "invited", password })).status,
    401,
  );
});
test("operational recovery preserves optional MFA policy and requires a new invitation", async (t) => {
  const { request, db } = await fixture(t);
  await setup(request);
  const invite = await recoverAdmin(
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
    (await db.query("SELECT mfa_enabled FROM users")).rows[0].mfa_enabled,
    0,
  );
  const activated = await request("/auth/activate", {
    token: invite,
    password,
  });
  assert.equal(activated.data.user.mfaEnabled, false);
  assert.equal((await request("/overview")).status, 200);
});
