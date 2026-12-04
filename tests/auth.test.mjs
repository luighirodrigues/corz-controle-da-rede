import test from "node:test";
import assert from "node:assert/strict";
import { generate } from "otplib";
import {
  fixture,
  activate,
  password,
  origin,
} from "./auth-fixture.mjs";
import { createMfa } from "../server/auth/mfa.mjs";
import {
  createAuth,
  hashPassword,
  validateUser,
  normalizeUsername,
} from "../server/auth.mjs";

test("origin, JSON and CSRF protect setup and authenticated mutations", async (t) => {
  const { request, server } = await fixture(t);
  const url = `http://127.0.0.1:${server.address().port}/api`;
  assert.equal(
    (
      await fetch(`${url}/setup`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await fetch(`${url}/setup`, {
        method: "POST",
        headers: { origin, "content-type": "text/plain" },
        body: "{}",
      })
    ).status,
    415,
  );
  assert.equal(
    (
      await fetch(`${url}/setup`, {
        method: "POST",
        headers: { origin, "content-type": "application/json" },
        body: "{broken",
      })
    ).status,
    400,
  );
  await activate(request);
  assert.equal(
    (await request("/users", { name: "Reader", username: "reader", role: "viewer" }))
      .status,
    201,
  );
  assert.equal(
    (
      await fetch(`${url}/users`, {
        method: "POST",
        headers: { origin, "content-type": "application/json" },
        body: "{}",
      })
    ).status,
    401,
  );
});

test("self deletion and last active administrator remain protected", async (t) => {
  const { request } = await fixture(t);
  await activate(request);
  assert.equal((await request("/users/1", {}, "DELETE")).status, 409);
  assert.equal(
    (
      await request(
        "/users/1",
        { name: "Fixture Admin", username: "admin", role: "viewer" },
        "PATCH",
      )
    ).status,
    409,
  );
  const created = await request("/users", {
    name: "Pending Admin",
    username: "pending",
    role: "admin",
  });
  assert.equal(created.status, 201);
  assert.equal(
    (
      await request(
        "/users/1",
        { name: "Fixture Admin", username: "admin", role: "viewer" },
        "PATCH",
      )
    ).status,
    409,
  );
});

test("malformed and out-of-range user ids keep the historical 401", async (t) => {
  const { request } = await fixture(t);
  await activate(request);
  const mutations = (id) => [
    [`/users/${id}/invite`, {}, "POST"],
    [`/users/${id}/reset`, {}, "POST"],
    [`/users/${id}/revoke`, {}, "POST"],
    [
      `/users/${id}`,
      { name: "Valid Name", username: "valid", role: "viewer" },
      "PATCH",
    ],
  ];
  for (const id of ["abc", "1.5", "-1", "0", "2147483648", "99999999999999999999"])
    for (const [path, body, method] of mutations(id))
      assert.equal(
        (await request(path, body, method)).status,
        401,
        `${method} ${path} must stay 401`,
      );
  assert.equal((await request("/users/999999", {}, "DELETE")).status, 401);
  assert.equal((await request("/users/abc", {}, "DELETE")).status, 401);
});

test("invitation creates password-only account and preserves viewer permissions", async (t) => {
  const { request } = await fixture(t);
  await activate(request);
  const created = await request("/users", {
    name: "Reader Fixture",
    username: "reader",
    role: "viewer",
  });
  await request("/logout", {});
  const activated = await request("/auth/activate", {
    token: created.data.token,
    password,
  });
  assert.equal(activated.status, 200);
  assert.equal(activated.data.user.mfaEnabled, false);
  assert.equal(
    (
      await request("/auth/activate", {
        token: created.data.token,
        password,
      })
    ).status,
    401,
  );
  assert.equal((await request("/overview")).status, 200);
  for (const route of ["/users", "/audit", "/security-audit", "/auth/sessions"])
    assert.equal((await request(route)).status, 403);
  for (const route of ["/sync", "/users", "/blocks"])
    assert.equal((await request(route, {})).status, 403);
});

test("role change revokes existing sessions atomically", async (t) => {
  const { request, db, config } = await fixture(t);
  await activate(request);
  const mfa = createMfa(config.mfaKey);
  const hash = await hashPassword(password);
  const row = (
    await db.query(
      "INSERT INTO users(name,username,password_hash,role,created_at,status,mfa_secret) VALUES('Second Admin','second',$1,'admin','fixture','active',$2) RETURNING *",
      [hash, mfa.seal(mfa.create({ username: "second" }).secret, 2)],
    )
  ).rows[0];
  const response = { cookie() {} };
  await createAuth({ db, config }).issue(response, row);
  assert.equal(
    (
      await db.query(
        "SELECT COUNT(*)::int n FROM sessions WHERE user_id=$1",
        [2],
      )
    ).rows[0].n,
    1,
  );
  assert.equal(
    (
      await request(
        "/users/2",
        {
          name: "Second Admin",
          username: "second",
          role: "viewer",
          status: "active",
        },
        "PATCH",
      )
    ).status,
    200,
  );
  assert.equal(
    (
      await db.query(
        "SELECT COUNT(*)::int n FROM sessions WHERE user_id=$1",
        [2],
      )
    ).rows[0].n,
    0,
  );
});

test("change-mfa reissues enrollment and invalidates the previous session and secret", async (t) => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  const changed = await request("/auth/change-mfa", {});
  assert.equal(changed.status, 200);
  assert.equal(changed.data.mfaRequired, true);
  assert.notEqual(changed.data.secret, account.secret);
  assert.equal((await request("/overview")).status, 401);
  const pending = (
    await db.query("SELECT status,mfa_enabled,mfa_secret FROM users WHERE id=1")
  ).rows[0];
  assert.equal(pending.status, "pending");
  assert.equal(pending.mfa_enabled, 1);
  assert.equal(pending.mfa_secret, null);
  const enrolled = await request("/auth/enroll", {
    challengeToken: changed.data.challengeToken,
    code: await generate({ secret: changed.data.secret }),
  });
  assert.equal(enrolled.status, 200);
  assert.equal(enrolled.data.user.id, 1);
  assert.equal(enrolled.data.recoveryCodes.length, 10);
  assert.equal((await request("/overview")).status, 200);
  assert.equal(
    (
      await request("/auth/enroll", {
        challengeToken: changed.data.challengeToken,
        code: await generate({ secret: changed.data.secret }),
      })
    ).status,
    401,
  );
});

test("change-password rotates the hash and revokes every session", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  const before = (
    await db.query("SELECT password_hash FROM users WHERE id=1")
  ).rows[0].password_hash;
  const replacement = "replacement fixture password 7712";
  assert.equal(
    (await request("/auth/change-password", { password: replacement })).status,
    200,
  );
  const after = (await db.query("SELECT password_hash FROM users WHERE id=1"))
    .rows[0].password_hash;
  assert.notEqual(after, before);
  assert.equal((await request("/overview")).status, 401);
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions")).rows[0].n,
    0,
  );
  assert.equal(
    (await request("/login", { username: "admin", password })).status,
    401,
  );
  const login = await request("/login", {
    username: "admin",
    password: replacement,
  });
  assert.equal(login.status, 200);
  assert.equal(login.data.mfaRequired, true);
});

test("logout-all revokes every session of the account", async (t) => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  await db.query("UPDATE users SET mfa_step=-1");
  const login = await request("/login", { username: "admin", password });
  assert.equal(login.status, 200);
  assert.equal(
    (
      await request("/auth/verify", {
        challengeToken: login.data.challengeToken,
        code: await generate({ secret: account.secret }),
      })
    ).status,
    200,
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions WHERE user_id=1"))
      .rows[0].n,
    2,
  );
  assert.equal((await request("/auth/logout-all", {})).status, 200);
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions WHERE user_id=1"))
      .rows[0].n,
    0,
  );
  assert.equal((await request("/overview")).status, 401);
});

test("five password failures persist and canonical login variants share account budget", async (t) => {
  const { request, db } = await fixture(t);
  await activate(request);
  await request("/logout", {});
  for (let i = 0; i < 5; i++)
    assert.equal(
      (await request("/login", { username: "ADMIN", password: "wrong" })).status,
      401,
    );
  assert.equal(
    (await request("/LOGIN/", { username: "admin", password: "wrong" })).status,
    429,
  );
  assert.ok(
    (
      await db.query("SELECT COUNT(*)::int n FROM auth_limits")
    ).rows[0].n > 0,
  );
});

test("username normalization is central and duplicate login maps to 409", async (t) => {
  const { request } = await fixture(t);
  assert.equal(normalizeUsername("  Mixed.Case  "), "mixed.case");
  await activate(request);
  const first = await request("/users", {
    name: "Duplicate Login",
    username: "  Mixed.Case  ",
    role: "viewer",
  });
  assert.equal(first.status, 201);
  assert.equal(first.data.user.username, "mixed.case");
  const duplicate = await request("/users", {
    name: "Duplicate Again",
    username: "MIXED.CASE",
    role: "viewer",
  });
  assert.equal(duplicate.status, 409);
  assert.equal(duplicate.data.error, "Este login já está em uso.");
});

test("long common passwords are rejected and legacy hashes remain verifiable", async () => {
  assert.throws(() =>
    validateUser({
      name: "Fixture",
      username: "fixture",
      role: "admin",
      password: "Password123456789!",
    }),
  );
  assert.equal(
    validateUser(
      { name: "Company Member", username: "cm.user", role: "company_member" },
      { passwordRequired: false },
    ).role,
    "company_member",
  );
  assert.throws(() =>
    validateUser(
      { name: "Invalid Role", username: "bad.role", role: "owner" },
      { passwordRequired: false },
    ),
  );
  const { verifyPassword } = await import("../server/auth.mjs");
  assert.equal(await verifyPassword(password, await hashPassword(password)), true);
});

test("MFA encryption binds secret to user and fails closed with missing/wrong key", async () => {
  const key = Buffer.alloc(32, 7).toString("base64"),
    mfa = createMfa(key),
    secret = mfa.create({ username: "fixture" }).secret,
    sealed = mfa.seal(secret, 1);
  assert.equal(mfa.open(sealed, 1), secret);
  assert.throws(() => mfa.open(sealed, 2));
  assert.throws(() => createMfa());
  assert.throws(() =>
    createMfa(Buffer.alloc(32, 8).toString("base64")).open(sealed, 1),
  );
});
