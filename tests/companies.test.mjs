import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import express from "express";
import { createTestDatabase } from "./postgres-fixture.mjs";
import { fixture, activate, password, origin } from "./auth-fixture.mjs";
import { MIGRATIONS_DIR, migrateSchema } from "../server/migrations/runner.mjs";
import {
  resolveCompanyScope,
  resolveRouterScope,
  requireCompanyScope,
} from "../server/companies/scope.mjs";

const DNS_READ_ROUTES = [
  "/status",
  "/clients",
  "/overview",
  "/insights",
  "/latency",
  "/client-activity?client=10.0.0.1",
  "/client-day?client=10.0.0.1&date=2026-12-04",
  "/hidden-domains",
  "/domains",
  "/site-clients?domain=example.com",
  "/blocks",
];

async function activateInvited(server, token, userPassword = password) {
  const res = await fetch(
    `http://127.0.0.1:${server.address().port}/api/auth/activate`,
    {
      method: "POST",
      headers: { origin, "content-type": "application/json" },
      body: JSON.stringify({ token, password: userPassword }),
    },
  );
  assert.equal(res.status, 200);
  return res.json();
}

async function createIsolatedSession(server, request, username, userPassword = password) {
  let cookie = "";
  let csrf = "";
  const clientRequest = async (path, body, method = body ? "POST" : "GET") => {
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
  const login = await clientRequest("/login", { username, password: userPassword });
  assert.equal(login.status, 200);
  return clientRequest;
}

test("incremental migration 003 preserves existing users/sessions and enforces composite router FK", async (t) => {
  const db = await createTestDatabase(t, { applyMigrations: false });
  const client = await db.pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())",
    );
    for (const name of ["001-initial.sql", "002-auth-credentials-at.sql"]) {
      await client.query(readFileSync(join(MIGRATIONS_DIR, name), "utf8"));
      await client.query("INSERT INTO schema_migrations(name) VALUES($1)", [name]);
    }
    const {
      rows: [existingAdmin],
    } = await client.query(
      "INSERT INTO users(name,username,password_hash,role,created_at,status) VALUES('Legacy Admin','legacy','hash','admin',now()::text,'active') RETURNING id",
    );
    await client.query(
      "INSERT INTO sessions(hash,user_id,csrf,expires_at) VALUES('legacy-session',$1,'csrf',$2)",
      [existingAdmin.id, Date.now() + 60000],
    );
    await client.query("COMMIT");

    const result = await migrateSchema({ client });
    assert.deepEqual(result.applied, [
      "003-companies-and-routers.sql",
      "004-router-operations.sql",
      "005-router-diagnostics.sql",
      "006-router-operation-removals.sql",
      "007-security-audit-detail.sql",
    ]);

    const persisted = await client.query(
      "SELECT u.role, s.hash FROM users u JOIN sessions s ON s.user_id = u.id WHERE u.id = $1",
      [existingAdmin.id],
    );
    assert.equal(persisted.rows.length, 1);
    assert.equal(persisted.rows[0].role, "admin");

    await assert.rejects(
      client.query(
        "INSERT INTO users(name,username,password_hash,role,created_at) VALUES('Bad','bad','hash','superuser',now()::text)",
      ),
      (err) => err.code === "23514",
    );

    const {
      rows: [compA],
    } = await client.query(
      "INSERT INTO companies(name) VALUES('Empresa A') RETURNING id",
    );
    const {
      rows: [compB],
    } = await client.query(
      "INSERT INTO companies(name) VALUES('Empresa B') RETURNING id",
    );
    const {
      rows: [routerB],
    } = await client.query(
      `INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username)
       VALUES($1,'Roteador B','huawei','AR280','10.10.0.1',22,'ssh','admin')
       RETURNING id, company_id, active, config_version, connection_status, available_actions, lan_networks, wan_targets`,
      [compB.id],
    );
    assert.equal(routerB.active, true);
    assert.equal(routerB.config_version, 1);
    assert.equal(routerB.connection_status, "untested");
    assert.deepEqual(routerB.available_actions, []);
    assert.deepEqual(routerB.lan_networks, []);
    assert.deepEqual(routerB.wan_targets, []);

    await client.query(
      `CREATE TABLE test_ops_probe (
        id integer GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        company_id integer NOT NULL,
        router_id integer NOT NULL,
        FOREIGN KEY (company_id, router_id) REFERENCES routers(company_id, id)
      )`,
    );
    await assert.rejects(
      client.query(
        "INSERT INTO test_ops_probe(company_id, router_id) VALUES($1, $2)",
        [compA.id, routerB.id],
      ),
      (err) => err.code === "23503",
    );
    await client.query(
      "INSERT INTO test_ops_probe(company_id, router_id) VALUES($1, $2)",
      [compB.id, routerB.id],
    );

    await assert.rejects(
      client.query("INSERT INTO router_credentials(router_id) VALUES($1)", [
        routerB.id,
      ]),
      (err) => err.code === "23514",
    );
    await client.query(
      "INSERT INTO router_credentials(router_id, ciphertext) VALUES($1, 'v1.cipher')",
      [routerB.id],
    );
  } finally {
    client.release();
  }
});

test("companies CRUD, memberships, cross-company 404, role 403 and live revocation without session refresh", async (t) => {
  const { request, db, server } = await fixture(t);
  await activate(request);

  const compA = await request("/companies", { name: "Empresa A" });
  assert.equal(compA.status, 201);
  assert.deepEqual(compA.data, { id: 1, name: "Empresa A", active: true });

  const compB = await request("/companies", { name: "Empresa B" });
  assert.equal(compB.status, 201);
  assert.deepEqual(compB.data, { id: 2, name: "Empresa B", active: true });

  const compInactive = await request("/companies", {
    name: "Empresa Inativa",
    active: false,
  });
  assert.equal(compInactive.status, 201);
  assert.equal(compInactive.data.active, false);

  const adminCompanies = await request("/companies");
  assert.equal(adminCompanies.status, 200);
  assert.deepEqual(adminCompanies.data.items, [
    { id: 1, name: "Empresa A", active: true, role: "admin" },
    { id: 2, name: "Empresa B", active: true, role: "admin" },
    { id: 3, name: "Empresa Inativa", active: false, role: "admin" },
  ]);

  const opInvite = await request("/users", {
    name: "Operador A",
    username: "op.a",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  assert.equal(opInvite.status, 201);
  assert.equal(opInvite.data.user.role, "company_member");

  const viewerAInvite = await request("/users", {
    name: "Leitor A",
    username: "viewer.a",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "viewer",
  });
  assert.equal(viewerAInvite.status, 201);

  const globalViewerInvite = await request("/users", {
    name: "Leitor Global",
    username: "viewer.global",
    role: "viewer",
  });
  assert.equal(globalViewerInvite.status, 201);

  // Global viewer cannot be added to company_memberships
  const badMemberPut = await request(
    `/companies/${compA.data.id}/members/${globalViewerInvite.data.user.id}`,
    { role: "viewer" },
    "PUT",
  );
  assert.equal(badMemberPut.status, 400);

  // Activate all three accounts without disturbing admin's session
  for (const invite of [opInvite, viewerAInvite, globalViewerInvite]) {
    await activateInvited(server, invite.data.token, password);
  }

  // Open isolated sessions concurrently for operator A, viewer A, and global viewer
  const opReq = await createIsolatedSession(server, request, "op.a");
  const viewerAReq = await createIsolatedSession(server, request, "viewer.a");
  const globalViewerReq = await createIsolatedSession(
    server,
    request,
    "viewer.global",
  );

  // Global viewer keeps DNS access and is blocked (403) from companies panel
  assert.equal((await globalViewerReq("/companies")).status, 403);
  assert.equal((await globalViewerReq("/companies/1/members")).status, 403);
  for (const dnsRoute of DNS_READ_ROUTES) {
    assert.equal(
      (await globalViewerReq(dnsRoute)).status,
      200,
      `global viewer should access ${dnsRoute}`,
    );
  }

  // company_member sees only active assigned companies and is blocked (403) from global DNS and admin routes
  const opList = await opReq("/companies");
  assert.equal(opList.status, 200);
  assert.deepEqual(opList.data.items, [
    { id: 1, name: "Empresa A", active: true, role: "operator" },
  ]);
  assert.equal((await opReq("/companies", { name: "Hack" })).status, 403);
  assert.equal(
    (await opReq(`/companies/${compA.data.id}`, { name: "Hack" }, "PATCH")).status,
    403,
  );
  assert.equal((await opReq(`/companies/${compA.data.id}/members`)).status, 403);

  for (const dnsRoute of DNS_READ_ROUTES) {
    assert.equal(
      (await opReq(dnsRoute)).status,
      403,
      `company_member operator must get 403 on ${dnsRoute}`,
    );
    assert.equal(
      (await viewerAReq(dnsRoute)).status,
      403,
      `company_member viewer must get 403 on ${dnsRoute}`,
    );
  }

  // Seed routers in A and B to test reusable scope mechanism
  const {
    rows: [routerA],
  } = await db.query(
    "INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username) VALUES($1,'RA','huawei','AR280','10.1.0.1',22,'ssh','u') RETURNING id",
    [compA.data.id],
  );
  const {
    rows: [routerB],
  } = await db.query(
    "INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username) VALUES($1,'RB','mikrotik','RB4011','10.2.0.1',443,'https','u') RETURNING id",
    [compB.data.id],
  );

  // Reusable scope helper checks (including transactional executor + row lock)
  const opUser = opInvite.data.user;
  const viewerAUser = viewerAInvite.data.user;
  const globalViewerUser = globalViewerInvite.data.user;

  await db.transaction(async (tx) => {
    const scopeA = await resolveCompanyScope(tx, {
      user: opUser,
      companyId: compA.data.id,
      requiredRoles: ["admin", "operator"],
      lock: "share",
    });
    assert.equal(scopeA.role, "operator");
    assert.equal(scopeA.company.id, compA.data.id);

    const rScope = await resolveRouterScope(tx, {
      user: opUser,
      companyId: compA.data.id,
      routerId: routerA.id,
      requiredRoles: ["admin", "operator"],
      companyLock: "share",
      routerLock: "update",
    });
    assert.equal(rScope.router.id, routerA.id);

    // Cross-company access -> 404
    await assert.rejects(
      resolveCompanyScope(tx, {
        user: opUser,
        companyId: compB.data.id,
        requiredRoles: ["admin", "operator", "viewer"],
      }),
      (err) => err.status === 404,
    );
    await assert.rejects(
      resolveRouterScope(tx, {
        user: opUser,
        companyId: compA.data.id,
        routerId: routerB.id,
      }),
      (err) => err.status === 404,
    );

    // Viewer of A on operator-only route -> 403
    await assert.rejects(
      resolveCompanyScope(tx, {
        user: viewerAUser,
        companyId: compA.data.id,
        requiredRoles: ["admin", "operator"],
      }),
      (err) => err.status === 403,
    );

    // Global viewer -> 403 even on viewer scope
    await assert.rejects(
      resolveCompanyScope(tx, {
        user: globalViewerUser,
        companyId: compA.data.id,
        requiredRoles: ["admin", "operator", "viewer"],
      }),
      (err) => err.status === 403,
    );

    // Admin can consult inactive company when allowInactiveAdmin is true
    const inactiveScope = await resolveCompanyScope(tx, {
      user: { id: 1, role: "admin" },
      companyId: compInactive.data.id,
      allowInactiveAdmin: true,
    });
    assert.equal(inactiveScope.company.active, false);
    assert.equal(inactiveScope.role, "admin");
  });

  // Live session check without regenerating session:
  // 1) Mount middleware probe using requireCompanyScope
  const probeApp = express();
  let probeUser = opUser;
  probeApp.use((req, _res, next) => {
    req.user = probeUser;
    next();
  });
  probeApp.get(
    "/companies/:companyId/op-probe",
    requireCompanyScope({ db, roles: ["admin", "operator"] }),
    (req, res) => res.json({ companyId: req.companyScope.company.id, role: req.companyScope.role }),
  );
  probeApp.use((err, _req, res, _next) =>
    res.status(err.status ?? 500).json({ error: err.message }),
  );
  const probeServer = probeApp.listen(0, "127.0.0.1");
  await new Promise((r) => probeServer.once("listening", r));
  t.after(() => new Promise((r) => probeServer.close(r)));
  const probeFetch = async (path) => {
    const res = await fetch(
      `http://127.0.0.1:${probeServer.address().port}${path}`,
    );
    return { status: res.status, data: await res.json() };
  };

  assert.equal((await probeFetch(`/companies/${compA.data.id}/op-probe`)).status, 200);
  assert.equal((await probeFetch(`/companies/${compB.data.id}/op-probe`)).status, 404);

  // Downgrade operator A -> viewer A in DB while opReq session stays open
  const downgraded = await request(
    `/companies/${compA.data.id}/members/${opUser.id}`,
    { role: "viewer" },
    "PUT",
  );
  assert.equal(downgraded.status, 200);
  assert.deepEqual(downgraded.data, { userId: opUser.id, role: "viewer" });

  // Open session immediately reflects viewer role without session regeneration
  assert.deepEqual((await opReq("/companies")).data.items, [
    { id: 1, name: "Empresa A", active: true, role: "viewer" },
  ]);
  assert.equal((await probeFetch(`/companies/${compA.data.id}/op-probe`)).status, 403);

  // Revoke membership from A while session stays open -> immediately disappears from GET /companies and 404 on scope
  const removed = await request(
    `/companies/${compA.data.id}/members/${opUser.id}`,
    {},
    "DELETE",
  );
  assert.equal(removed.status, 200);
  assert.deepEqual((await opReq("/companies")).data.items, []);
  assert.equal((await probeFetch(`/companies/${compA.data.id}/op-probe`)).status, 404);

  // Deactivate company A while viewer A's session stays open -> viewer A sees empty list and 404 on scope
  const deactivated = await request(
    `/companies/${compA.data.id}`,
    { active: false },
    "PATCH",
  );
  assert.equal(deactivated.status, 200);
  assert.equal(deactivated.data.active, false);
  assert.deepEqual((await viewerAReq("/companies")).data.items, []);
  probeUser = viewerAUser;
  assert.equal((await probeFetch(`/companies/${compA.data.id}/op-probe`)).status, 404);

  // Admin can still consult members of inactive company A
  const membersInactive = await request(`/companies/${compA.data.id}/members`);
  assert.equal(membersInactive.status, 200);
  assert.deepEqual(membersInactive.data.items, [
    { userId: viewerAUser.id, role: "viewer" },
  ]);

  // Adding a member to an inactive company returns 409; malformed/out-of-range IDs return 404
  assert.equal(
    (
      await request(
        `/companies/${compA.data.id}/members/${opUser.id}`,
        { role: "operator" },
        "PUT",
      )
    ).status,
    409,
  );
  for (const badId of ["abc", "0", "-1", "2147483648"]) {
    assert.equal(
      (await request(`/companies/${badId}`, { name: "X" }, "PATCH")).status,
      404,
    );
    assert.equal((await request(`/companies/${badId}/members`)).status, 404);
    assert.equal(
      (
        await request(
          `/companies/${compB.data.id}/members/${badId}`,
          { role: "viewer" },
          "PUT",
        )
      ).status,
      404,
    );
    assert.equal(
      (await request(`/companies/${compB.data.id}/members/${badId}`, {}, "DELETE"))
        .status,
      404,
    );
  }

  // Stale strong auth denies membership mutations until reauthenticated
  await db.query("UPDATE sessions SET strong_at=$1", [Date.now() - 6 * 60000]);
  assert.equal(
    (
      await request(
        `/companies/${compB.data.id}/members/${opUser.id}`,
        { role: "operator" },
        "PUT",
      )
    ).status,
    403,
  );
  assert.equal(
    (
      await request(
        `/companies/${compB.data.id}/members/${viewerAUser.id}`,
        {},
        "DELETE",
      )
    ).status,
    403,
  );
});
