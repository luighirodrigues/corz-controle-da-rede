import test from "node:test";
import assert from "node:assert/strict";
import { generate } from "otplib";
import { fixture, activate, password } from "./auth-fixture.mjs";

test("password alone never grants API access; replayed TOTP and challenge fail", async (t) => {
  const { request } = await fixture(t);
  const account = await activate(request);
  await request("/logout", {});
  const login = await request("/login", { username: "admin", password });
  assert.equal(login.status, 200);
  assert.equal(login.data.user, undefined);
  for (const route of ["/clients", "/domains", "/overview", "/users", "/audit"])
    assert.equal((await request(route)).status, 401);
  assert.equal(
    (
      await request("/auth/verify", {
        challengeToken: login.data.challengeToken,
        code: await generate({ secret: account.secret }),
      })
    ).status,
    401,
  );
});

test("recovery grants only reenrollment and consumes code once", async (t) => {
  const { request } = await fixture(t);
  const account = await activate(request);
  await request("/logout", {});
  const recovered = await request("/auth/recover", {
    username: "admin",
    password,
    code: account.recoveryCodes[0],
  });
  assert.equal(recovered.status, 200);
  assert.ok(recovered.data.secret);
  assert.equal((await request("/overview")).status, 401);
  assert.equal(
    (
      await request("/auth/recover", {
        username: "admin",
        password,
        code: account.recoveryCodes[0],
      })
    ).status,
    401,
  );
  const completed = await request("/auth/enroll", {
    challengeToken: recovered.data.challengeToken,
    code: await generate({ secret: recovered.data.secret }),
  });
  assert.equal(completed.status, 200);
});

test("polling never extends idle and expired sessions cannot read", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  const before = (
    await db.query("SELECT activity_at FROM sessions")
  ).rows[0].activity_at;
  await request("/overview");
  assert.equal(
    (await db.query("SELECT activity_at FROM sessions")).rows[0].activity_at,
    before,
  );
  await db.query("UPDATE sessions SET activity_at=$1", [
    Date.now() - 31 * 60000,
  ]);
  assert.equal((await request("/overview")).status, 401);
});

test("reset changes password only, preserves MFA and revokes sessions", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  const reset = await request("/users/1/reset", {});
  assert.equal(reset.status, 200);
  const old = (await db.query("SELECT mfa_secret FROM users")).rows[0].mfa_secret;
  const finished = await request("/auth/reset", {
    token: reset.data.token,
    password: "replacement fixture password 123",
  });
  assert.equal(finished.status, 200);
  assert.equal(finished.data.user, undefined);
  assert.equal(
    (await db.query("SELECT mfa_secret FROM users")).rows[0].mfa_secret,
    old,
  );
  assert.equal((await request("/overview")).status, 401);
  assert.equal(
    (
      await request("/auth/reset", {
        token: reset.data.token,
        password,
      })
    ).status,
    401,
  );
});

test("persistent failure budget survives renewed challenges and does not punish successful login", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  await request("/logout", {});
  for (let i = 0; i < 5; i++) {
    const login = await request("/login", { username: "admin", password });
    assert.equal(login.status, 200);
    await request("/auth/verify", {
      challengeToken: login.data.challengeToken,
      code: "invalid",
    });
  }
  const login = await request("/login", { username: "admin", password });
  assert.equal(
    (
      await request("/auth/verify", {
        challengeToken: login.data.challengeToken,
        code: "111111",
      })
    ).status,
    429,
  );
  assert.ok(
    (
      await db.query("SELECT COUNT(*)::int n FROM auth_limits")
    ).rows[0].n > 0,
  );
});
