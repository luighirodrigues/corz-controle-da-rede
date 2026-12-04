import test from "node:test";
import assert from "node:assert/strict";
import { fixture, activate, password, origin } from "./auth-fixture.mjs";

async function createIsolatedClient(server) {
  let cookie = "";
  let csrf = "";
  return async (path, body, method = body ? "POST" : "GET") => {
    const res = await fetch(
      `http://127.0.0.1:${server.address().port}/api${path}`,
      {
        method,
        headers: {
          origin,
          cookie,
          "content-type": "application/json",
          "x-csrf-token": csrf,
        },
        body: body ? JSON.stringify(body) : undefined,
      },
    );
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    const data = await res.json();
    if (data.csrfToken) csrf = data.csrfToken;
    return { status: res.status, data, headers: res.headers };
  };
}

test("company_member invite is transactional and activation ignores client-supplied scope", async (t) => {
  const { request, db, server } = await fixture(t);
  await activate(request);

  const compA = await request("/companies", { name: "Empresa A" });
  const compB = await request("/companies", { name: "Empresa B" });
  const compInactive = await request("/companies", {
    name: "Empresa Inativa",
    active: false,
  });

  // Missing or invalid company scope for company_member fails and leaves no user
  for (const invalidBody of [
    { name: "No Co", username: "noco", role: "company_member" },
    {
      name: "No Role",
      username: "norole",
      role: "company_member",
      companyId: compA.data.id,
    },
    {
      name: "Bad Role",
      username: "badrole",
      role: "company_member",
      companyId: compA.data.id,
      companyRole: "admin",
    },
    {
      name: "Inactive Co",
      username: "inactiveco",
      role: "company_member",
      companyId: compInactive.data.id,
      companyRole: "operator",
    },
  ]) {
    assert.equal((await request("/users", invalidBody)).status, 400);
  }
  assert.equal(
    (
      await request("/users", {
        name: "Missing Co",
        username: "missingco",
        role: "company_member",
        companyId: 9999,
        companyRole: "operator",
      })
    ).status,
    404,
  );
  // Global admin/viewer reject companyId/companyRole
  assert.equal(
    (
      await request("/users", {
        name: "Viewer Co",
        username: "viewerco",
        role: "viewer",
        companyId: compA.data.id,
        companyRole: "viewer",
      })
    ).status,
    400,
  );
  assert.equal(
    (await db.query("SELECT COUNT(*)::int n FROM users")).rows[0].n,
    1,
  );

  // Valid company_member invite creates pending user, membership and invite challenge together
  const created = await request("/users", {
    name: "Leitor Empresa A",
    username: "leitor.a",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "viewer",
  });
  assert.equal(created.status, 201);
  assert.equal(created.data.user.role, "company_member");

  const guest = await createIsolatedClient(server);
  // Attacker attempts to escalate role/company during public activation
  const activated = await guest("/auth/activate", {
    token: created.data.token,
    password,
    role: "admin",
    companyId: compB.data.id,
    companyRole: "operator",
  });
  assert.equal(activated.status, 200);
  assert.equal(activated.data.user.role, "company_member");

  const companies = await guest("/companies");
  assert.equal(companies.status, 200);
  assert.deepEqual(companies.data.items, [
    { id: compA.data.id, name: "Empresa A", active: true, role: "viewer" },
  ]);
  assert.equal((await guest("/overview")).status, 403);
});

test("expired, reissued, and revoked company invites fail safely and preserve two-company access", async (t) => {
  const { request, db, server } = await fixture(t);
  await activate(request);

  const compA = await request("/companies", { name: "Empresa A" });
  const compB = await request("/companies", { name: "Empresa B" });

  // 1) Expired invite
  const expiredInvite = await request("/users", {
    name: "Expirado",
    username: "expirado",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  await db.query("UPDATE auth_challenges SET expires_at=0 WHERE user_id=$1", [
    expiredInvite.data.user.id,
  ]);
  const guestExpired = await createIsolatedClient(server);
  assert.equal(
    (
      await guestExpired("/auth/activate", {
        token: expiredInvite.data.token,
        password,
      })
    ).status,
    401,
  );

  // Reissue invite invalidates previous token and preserves scope
  const reissued = await request(
    `/users/${expiredInvite.data.user.id}/invite`,
    {},
  );
  assert.equal(reissued.status, 200);
  assert.notEqual(reissued.data.token, expiredInvite.data.token);
  assert.equal(
    (
      await guestExpired("/auth/activate", {
        token: expiredInvite.data.token,
        password,
      })
    ).status,
    401,
  );

  // 2) Revoking membership before activation blocks activation AND invite reissue
  assert.equal(
    (
      await request(
        `/companies/${compA.data.id}/members/${expiredInvite.data.user.id}`,
        {},
        "DELETE",
      )
    ).status,
    200,
  );
  assert.equal(
    (await request(`/users/${expiredInvite.data.user.id}/invite`, {})).status,
    409,
  );
  assert.equal(
    (
      await guestExpired("/auth/activate", {
        token: reissued.data.token,
        password,
      })
    ).status,
    401,
  );
  const stillPending = (
    await db.query("SELECT status FROM users WHERE id=$1", [
      expiredInvite.data.user.id,
    ])
  ).rows[0];
  assert.equal(stillPending.status, "pending");

  // 3) Deactivating company before activation blocks activation
  const deactivatedCoInvite = await request("/users", {
    name: "Inativa",
    username: "inativa.u",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  assert.equal(
    (await request(`/companies/${compA.data.id}`, { active: false }, "PATCH"))
      .status,
    200,
  );
  assert.equal(
    (
      await guestExpired("/auth/activate", {
        token: deactivatedCoInvite.data.token,
        password,
      })
    ).status,
    401,
  );
  assert.equal(
    (await request(`/companies/${compA.data.id}`, { active: true }, "PATCH"))
      .status,
    200,
  );

  // 4) Operator with memberships in two companies (A and B)
  const twoCoInvite = await request("/users", {
    name: "Multi Empresa",
    username: "multi.op",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  assert.equal(
    (
      await request(
        `/companies/${compB.data.id}/members/${twoCoInvite.data.user.id}`,
        { role: "operator" },
        "PUT",
      )
    ).status,
    200,
  );
  const multiGuest = await createIsolatedClient(server);
  assert.equal(
    (
      await multiGuest("/auth/activate", {
        token: twoCoInvite.data.token,
        password,
      })
    ).status,
    200,
  );
  assert.deepEqual((await multiGuest("/companies")).data.items, [
    { id: compA.data.id, name: "Empresa A", active: true, role: "operator" },
    { id: compB.data.id, name: "Empresa B", active: true, role: "operator" },
  ]);

  // Revoking session (/users/:id/revoke) invalidates active session immediately
  assert.equal(
    (await request(`/users/${twoCoInvite.data.user.id}/revoke`, {})).status,
    200,
  );
  assert.equal((await multiGuest("/companies")).status, 401);

  // Changing global role from company_member to viewer clears memberships and grants DNS read
  assert.equal(
    (
      await request(
        `/users/${twoCoInvite.data.user.id}`,
        {
          name: "Multi Empresa",
          username: "multi.op",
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
        "SELECT COUNT(*)::int n FROM company_memberships WHERE user_id=$1",
        [twoCoInvite.data.user.id],
      )
    ).rows[0].n,
    0,
  );
  const nowViewer = await createIsolatedClient(server);
  assert.equal(
    (await nowViewer("/login", { username: "multi.op", password })).status,
    200,
  );
  assert.equal((await nowViewer("/overview")).status, 200);
  assert.equal((await nowViewer("/companies")).status, 403);

  // Last active admin cannot be demoted to company_member
  assert.equal(
    (
      await request(
        "/users/1",
        {
          name: "Fixture Admin",
          username: "admin",
          role: "company_member",
        },
        "PATCH",
      )
    ).status,
    409,
  );

  // Concurrent invite reissue and activation serialize cleanly (at most one wins)
  const raceInvite = await request("/users", {
    name: "Corrida",
    username: "corrida",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  assert.equal(raceInvite.status, 201);
  const raceGuest = await createIsolatedClient(server);
  const [reissueOutcome, activateOutcome] = await Promise.all([
    request(`/users/${raceInvite.data.user.id}/invite`, {}),
    raceGuest("/auth/activate", { token: raceInvite.data.token, password }),
  ]);
  assert.ok(
    (reissueOutcome.status === 200 && activateOutcome.status === 401) ||
      (reissueOutcome.status === 400 && activateOutcome.status === 200),
  );
});
