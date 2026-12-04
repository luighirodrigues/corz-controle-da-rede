import test from "node:test";
import assert from "node:assert/strict";
import { fixture, password } from "./auth-fixture.mjs";
import { createAuth } from "../server/auth.mjs";
import { bootstrapAdmin } from "../scripts/bootstrap-admin.mjs";
import { createTestDatabase } from "./postgres-fixture.mjs";

const setup = (request, username = "admin") =>
  request("/setup", {
    name: `Admin ${username}`,
    username,
    password,
    token: "fixture-setup-token-long-enough",
  });

test("concurrent setup creates exactly one first administrator", async (t) => {
  const { request, db } = await fixture(t);
  const results = await Promise.all([
    setup(request, "first"),
    setup(request, "second"),
  ]);
  assert.deepEqual(
    results.map((r) => r.status).sort(),
    [200, 409],
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM users")).rows[0].n,
    1,
  );
});

test("concurrent invite activation consumes the invitation once", async (t) => {
  const { request, db } = await fixture(t);
  assert.equal((await setup(request)).status, 200);
  const invite = await request("/users", {
    name: "Invited Reader",
    username: "reader",
    role: "viewer",
  });
  await request("/logout", {});
  const results = await Promise.all([
    request("/auth/activate", { token: invite.data.token, password }),
    request("/auth/activate", { token: invite.data.token, password }),
  ]);
  assert.deepEqual(
    results.map((r) => r.status).sort(),
    [200, 401],
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions")).rows[0].n,
    1,
  );
});

test("concurrent recovery consumes the same code once", async (t) => {
  const { request, db } = await fixture(t);
  assert.equal((await setup(request)).status, 200);
  const enable = await request("/auth/mfa/enable", { password });
  const { generate } = await import("otplib");
  const confirmed = await request("/auth/mfa/confirm", {
    challengeToken: enable.data.challengeToken,
    code: await generate({ secret: enable.data.secret }),
  });
  assert.equal(confirmed.status, 200);
  await request("/logout", {});
  const body = {
    username: "admin",
    password,
    code: confirmed.data.recoveryCodes[0],
  };
  const results = await Promise.all([
    request("/auth/recover", body),
    request("/auth/recover", body),
  ]);
  assert.deepEqual(
    results.map((r) => r.status).sort(),
    [200, 401],
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM recovery_codes")).rows[0].n,
    0,
  );
});

test("concurrent demotions leave one active administrator", async (t) => {
  const { request, db } = await fixture(t);
  assert.equal((await setup(request, "admin1")).status, 200);
  const invite = await request("/users", {
    name: "Admin Two",
    username: "admin2",
    role: "admin",
  });
  assert.equal(invite.status, 201);
  assert.equal(
    (await request("/auth/activate", { token: invite.data.token, password }))
      .status,
    200,
  );
  assert.equal(
    (await request("/login", { username: "admin1", password })).status,
    200,
  );
  const results = await Promise.all([
    request(
      "/users/2",
      { name: "Admin Two", username: "admin2", role: "viewer", status: "active" },
      "PATCH",
    ),
    request(
      "/users/1",
      { name: "Admin admin1", username: "admin1", role: "viewer", status: "active" },
      "PATCH",
    ),
  ]);
  assert.deepEqual(
    results.map((r) => r.status).sort(),
    [200, 409],
  );
  assert.equal(
    (
      await db.query(
        "SELECT COUNT(*)::int n FROM users WHERE role='admin' AND status='active'",
      )
    ).rows[0].n,
    1,
  );
});

test("concurrent bootstrap issues only one first-administrator invite", async (t) => {
  const db = await createTestDatabase();
  t.after(() => db.close());
  const results = await Promise.allSettled([
    bootstrapAdmin(db, { name: "Bootstrap One", username: "bootstrap-one" }),
    bootstrapAdmin(db, { name: "Bootstrap Two", username: "bootstrap-two" }),
  ]);
  assert.equal(
    results.filter((result) => result.status === "fulfilled").length,
    1,
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM users")).rows[0].n,
    1,
  );
});

test("bootstrap and development setup share the first-admin lock", async (t) => {
  const { request, db } = await fixture(t);
  const [setupResult, bootstrapResult] = await Promise.all([
    setup(request, "setup-first"),
    bootstrapAdmin(db, {
      name: "Bootstrap First",
      username: "bootstrap-first",
    }).then(
      () => "created",
      () => "rejected",
    ),
  ]);
  const setupCreated = setupResult.status === 200 ? 1 : 0;
  const bootstrapCreated = bootstrapResult === "created" ? 1 : 0;
  assert.equal(setupCreated + bootstrapCreated, 1);
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM users")).rows[0].n,
    1,
  );
});

test("a session is never issued against a revoked auth_version", async (t) => {
  const { request, db, config } = await fixture(t);
  assert.equal((await setup(request)).status, 200);
  await db.query("DELETE FROM sessions");
  const row = (await db.query("SELECT * FROM users WHERE id=1")).rows[0];
  const auth = createAuth({ db, config });
  await db.query("UPDATE users SET auth_version=auth_version+1 WHERE id=1");
  await assert.rejects(
    () => auth.issue({ cookie() {} }, row),
    (error) => error.status === 401,
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions")).rows[0].n,
    0,
  );
});

test("concurrent revocation and issuance never leave a usable session", async (t) => {
  const { request, db, config } = await fixture(t);
  assert.equal((await setup(request)).status, 200);
  const row = (await db.query("SELECT * FROM users WHERE id=1")).rows[0];
  const auth = createAuth({ db, config });
  const [issued] = await Promise.allSettled([
    auth.issue({ cookie() {} }, row),
    auth.revoke(1),
  ]);
  assert.ok(["fulfilled", "rejected"].includes(issued.status));
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM sessions")).rows[0].n,
    0,
  );
});
