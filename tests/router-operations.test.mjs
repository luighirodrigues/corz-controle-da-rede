import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import express from "express";
import { generate } from "otplib";
import { createTestDatabase } from "./postgres-fixture.mjs";
import { activate, origin, password } from "./auth-fixture.mjs";
import { MIGRATIONS_DIR, migrateSchema } from "../server/migrations/runner.mjs";
import { createAuth, safeEqual } from "../server/auth.mjs";
import { HttpError } from "../server/errors.mjs";
import { USERNAME_UNIQUE_INDEX } from "../server/postgres.mjs";
import { installAuthRoutes } from "../server/auth/routes.mjs";
import { installCompanyRoutes } from "../server/companies/routes.mjs";
import { createRouterOperations } from "../server/routers/operations.mjs";
import { installRouterOperationRoutes } from "../server/routers/operation-routes.mjs";

function createOperationsApp({ db, config, routerService, operationTimeoutMs = 5000 }) {
  const app = express();
  app.use((req, res, next) => {
    req.requestId = randomBytes(16).toString("hex");
    res.setHeader("X-Request-ID", req.requestId);
    next();
  });
  const auth = createAuth({ config, db });
  const api = express.Router();
  app.use("/api", api);
  api.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  api.use((req, _res, next) => {
    if (["POST", "PATCH", "DELETE", "PUT"].includes(req.method)) {
      if (req.get("origin") !== config.appOrigin) {
        return next(new HttpError(403, "Origem não autorizada."));
      }
      if (
        req.get("content-length") &&
        req.get("content-length") !== "0" &&
        !req.is("application/json")
      ) {
        return next(new HttpError(415, "Envie os dados em JSON."));
      }
    }
    next();
  });
  api.use(express.json({ limit: "16kb", strict: true }));
  api.use(auth.middleware);
  api.use((req, _res, next) => {
    if (
      ["POST", "PATCH", "DELETE", "PUT"].includes(req.method) &&
      req.user &&
      !safeEqual(req.get("x-csrf-token"), req.session.csrf)
    ) {
      return next(
        new HttpError(403, "Sessão de formulário inválida. Atualize a página."),
      );
    }
    next();
  });
  const { audit } = installAuthRoutes(api, { auth, config, db });
  api.use(auth.requireUser);
  installCompanyRoutes(api, { auth, db, audit });
  const operations = createRouterOperations({
    db,
    routerService,
    operationTimeoutMs,
  });
  installRouterOperationRoutes(api, { db, auth, operations, audit });
  api.use((_req, _res, next) =>
    next(new HttpError(404, "Rota não encontrada.")),
  );
  app.use((error, _req, res, _next) => {
    const duplicateUsername =
      error?.code === "23505" && error?.constraint === USERNAME_UNIQUE_INDEX;
    const status = duplicateUsername ? 409 : error.status ?? 500;
    let message = duplicateUsername
      ? "Este login já está em uso."
      : status === 500
        ? "Ocorreu um erro interno."
        : error.message;
    if (error.type === "entity.parse.failed") message = "JSON inválido.";
    res.status(status).json({ error: message });
  });
  return { app, operations };
}

function createFakeRouterService(initialStateByRouter = {}) {
  const states = new Map(Object.entries(initialStateByRouter));
  const calls = [];
  const defaultState = () => ({
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["wan1"],
    portForwards: [],
    dmz: { enabled: false, internalIp: null, wan: null },
    conntrackEntries: 12,
  });
  const stateFor = (routerId) => {
    const key = String(routerId);
    if (!states.has(key)) states.set(key, defaultState());
    return states.get(key);
  };

  let customOpenTarget = null;
  let customActionsFor = null;

  const service = {
    calls,
    stateFor,
    setOpenTarget(fn) {
      customOpenTarget = fn;
    },
    setActionsFor(fn) {
      customActionsFor = fn;
    },
    actionsFor(routerRow) {
      if (customActionsFor) return customActionsFor(routerRow);
      return Array.isArray(routerRow.available_actions)
        ? routerRow.available_actions
        : [];
    },
    async openTarget(routerRow, context = {}) {
      calls.push({ step: "openTarget", routerId: routerRow.id });
      if (customOpenTarget) {
        return customOpenTarget(routerRow, context, stateFor(routerRow.id));
      }
      const st = stateFor(routerRow.id);
      return {
        async readState(req, { signal } = {}) {
          if (signal?.aborted) throw new Error("aborted");
          calls.push({ step: "readState", routerId: routerRow.id, type: req.type });
          return structuredClone(st);
        },
        async execute(req, { signal } = {}) {
          if (signal?.aborted) throw new Error("aborted");
          calls.push({
            step: "execute",
            routerId: routerRow.id,
            type: req.type,
            parameters: req.parameters,
            wan: req.wan,
          });
          if (req.type === "conntrack_clear") {
            const clearedCount = st.conntrackEntries ?? 0;
            st.conntrackEntries = 0;
            return { clearedCount };
          }
          if (req.type === "port_forward") {
            st.portForwards.push({
              protocol: req.parameters.protocol,
              externalPort: req.parameters.externalPort,
              internalIp: req.parameters.internalIp,
              internalPort: req.parameters.internalPort,
              wan: req.wan,
            });
            return { applied: true };
          }
          if (req.type === "dmz") {
            st.dmz = {
              enabled: true,
              internalIp: req.parameters.internalIp,
              wan: req.wan,
            };
            return { applied: true };
          }
          throw new Error(`Unsupported type: ${req.type}`);
        },
        async verify(req, { signal } = {}) {
          if (signal?.aborted) throw new Error("aborted");
          calls.push({ step: "verify", routerId: routerRow.id, type: req.type });
          if (req.type === "conntrack_clear") {
            return {
              verified: st.conntrackEntries === 0,
              clearedCount: req.executeResult?.clearedCount ?? 0,
            };
          }
          if (req.type === "port_forward") {
            const match = st.portForwards.some(
              (rule) =>
                rule.protocol === req.parameters.protocol &&
                rule.externalPort === req.parameters.externalPort &&
                rule.internalIp === req.parameters.internalIp &&
                rule.internalPort === req.parameters.internalPort &&
                rule.wan === req.wan,
            );
            return { verified: match };
          }
          if (req.type === "dmz") {
            const match =
              st.dmz?.enabled === true &&
              st.dmz?.internalIp === req.parameters.internalIp &&
              st.dmz?.wan === req.wan;
            return { verified: match };
          }
          return { verified: false };
        },
        async close() {
          calls.push({ step: "close", routerId: routerRow.id });
        },
      };
    },
  };
  return service;
}

async function setupHttpFixture(t, { routerService, operationTimeoutMs = 5000 } = {}) {
  const db = await createTestDatabase(t);
  const config = {
    nodeEnv: "test",
    appOrigin: origin,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "fixture-setup-token-long-enough",
    retentionDays: 90,
  };
  const service = routerService ?? createFakeRouterService();
  const { app, operations } = createOperationsApp({
    db,
    config,
    routerService: service,
    operationTimeoutMs,
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  t.after(async () => {
    await new Promise((r) => server.close(r));
  });

  const makeClient = () => {
    let cookie = "";
    let csrf = "";
    return async (path, body, method = body !== undefined ? "POST" : "GET") => {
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
          body: body !== undefined ? JSON.stringify(body) : undefined,
        },
      );
      const setCookie = res.headers.get("set-cookie");
      if (setCookie) cookie = setCookie.split(";")[0];
      const data = await res.json();
      if (data.csrfToken) csrf = data.csrfToken;
      return { status: res.status, data, headers: res.headers };
    };
  };

  const adminReq = makeClient();
  const admin = await activate(adminReq);

  const loginClient = async (username, userPassword = password) => {
    const req = makeClient();
    const res = await req("/login", { username, password: userPassword });
    assert.equal(res.status, 200);
    return req;
  };

  const inviteAndActivate = async ({ name, username, role, companyId, companyRole }) => {
    const payload = { name, username, role };
    if (companyId !== undefined) payload.companyId = companyId;
    if (companyRole !== undefined) payload.companyRole = companyRole;
    const inv = await adminReq("/users", payload);
    assert.equal(inv.status, 201);
    const actReq = makeClient();
    const act = await actReq("/auth/activate", {
      token: inv.data.token,
      password,
    });
    assert.equal(act.status, 200);
    return { user: inv.data.user, request: await loginClient(username) };
  };

  const insertRouter = async ({
    companyId,
    name = "AR280 Lab",
    brand = "huawei",
    model = "AR280",
    host = "10.20.0.1",
    port = 22,
    transport = "ssh",
    username = "panel",
    firmware = "V600R025C10SPC200B833",
    active = true,
    configVersion = 1,
    lanNetworks = ["192.168.112.0/24"],
    wanTargets = ["wan1"],
    connectionStatus = "valid",
    connectionTestedVersion = 1,
    availableActions = ["conntrack_clear", "port_forward", "dmz"],
  }) => {
    const {
      rows: [router],
    } = await db.query(
      `INSERT INTO routers(
        company_id, name, brand, model, management_host, management_port,
        transport, username, firmware, active, config_version,
        lan_networks, wan_targets, connection_status, connection_tested_at,
        connection_tested_version, available_actions
      ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13::jsonb,$14,now(),$15,$16::jsonb)
      RETURNING *`,
      [
        companyId,
        name,
        brand,
        model,
        host,
        port,
        transport,
        username,
        firmware,
        active,
        configVersion,
        JSON.stringify(lanNetworks),
        JSON.stringify(wanTargets),
        connectionStatus,
        connectionTestedVersion,
        JSON.stringify(availableActions),
      ],
    );
    return router;
  };

  return {
    db,
    server,
    operations,
    routerService: service,
    admin,
    adminReq,
    inviteAndActivate,
    insertRouter,
    loginClient,
  };
}

test("incremental migration 004 enforces composite FK, idempotency, active/inconclusive partial unique lock, and resolution invariants", async (t) => {
  const db = await createTestDatabase(t, { applyMigrations: false });
  const client = await db.pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())",
    );
    for (const name of [
      "001-initial.sql",
      "002-auth-credentials-at.sql",
      "003-companies-and-routers.sql",
    ]) {
      await client.query(readFileSync(join(MIGRATIONS_DIR, name), "utf8"));
      await client.query("INSERT INTO schema_migrations(name) VALUES($1)", [name]);
    }
    const {
      rows: [user],
    } = await client.query(
      "INSERT INTO users(name,username,password_hash,role,created_at,status) VALUES('Op','op','hash','company_member',now()::text,'active') RETURNING id",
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
      "INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username) VALUES($1,'RB','huawei','AR280','10.0.0.2',22,'ssh','u') RETURNING id",
      [compB.id],
    );
    await client.query("COMMIT");

    const applied = await migrateSchema({ client });
    assert.deepEqual(applied.applied, [
      "004-router-operations.sql",
      "005-router-diagnostics.sql",
    ]);

    const rerun = await migrateSchema({ client });
    assert.deepEqual(rerun.applied, []);

    // Composite FK rejects (compA, routerB)
    await assert.rejects(
      client.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
         VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-fk','running')`,
        [compA.id, routerB.id, user.id],
      ),
      (err) => err.code === "23503",
    );

    // Valid running row
    const {
      rows: [op1],
    } = await client.query(
      `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
       VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-1','running') RETURNING id`,
      [compB.id, routerB.id, user.id],
    );

    // Duplicate idempotency key on same router -> 23505
    await assert.rejects(
      client.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
         VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-1','confirmed')`,
        [compB.id, routerB.id, user.id],
      ),
      (err) => err.code === "23505",
    );

    // Second running operation on same router blocked by partial unique index -> 23505
    await assert.rejects(
      client.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
         VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-2','running')`,
        [compB.id, routerB.id, user.id],
      ),
      (err) => err.code === "23505",
    );

    // Move op1 to unresolved inconclusive -> still blocks k-2
    await client.query(
      "UPDATE router_operations SET status='inconclusive', finished_at=now() WHERE id=$1",
      [op1.id],
    );
    await assert.rejects(
      client.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
         VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-2','running')`,
        [compB.id, routerB.id, user.id],
      ),
      (err) => err.code === "23505",
    );

    // Resolution check rejects partial resolution fields (23514)
    await assert.rejects(
      client.query(
        "UPDATE router_operations SET resolved_at=now() WHERE id=$1",
        [op1.id],
      ),
      (err) => err.code === "23514",
    );

    // Full resolution unblocks router for k-2
    await client.query(
      "UPDATE router_operations SET resolved_at=now(), resolved_by=$1, resolution_reason='Verificado' WHERE id=$2",
      [user.id, op1.id],
    );
    const {
      rows: [op2],
    } = await client.query(
      `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,finished_at)
       VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'k-2','confirmed',now()) RETURNING id`,
      [compB.id, routerB.id, user.id],
    );

    // CHECK prevents setting resolution fields on confirmed operation
    await assert.rejects(
      client.query(
        "UPDATE router_operations SET resolved_at=now(), resolved_by=$1, resolution_reason='Nope' WHERE id=$2",
        [user.id, op2.id],
      ),
      (err) => err.code === "23514",
    );
  } finally {
    client.release();
  }
});

test("scope order (404 swapped IDs before 403 viewer), strong auth, strict validation, and all 3 action flows with pagination", async (t) => {
  const {
    db,
    adminReq,
    inviteAndActivate,
    insertRouter,
    routerService,
  } = await setupHttpFixture(t);

  const compA = (await adminReq("/companies", { name: "Empresa A" })).data;
  const compB = (await adminReq("/companies", { name: "Empresa B" })).data;
  const compInactive = (
    await adminReq("/companies", { name: "Empresa Inativa", active: false })
  ).data;

  const routerA = await insertRouter({ companyId: compA.id, name: "Router A" });
  const routerB = await insertRouter({ companyId: compB.id, name: "Router B" });
  const routerInactive = await insertRouter({
    companyId: compInactive.id,
    name: "Router Inativo",
    active: false,
  });

  // Seed historical op on inactive company/router for admin check
  await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,finished_at,result)
     VALUES($1,$2,1,1,'conntrack_clear','{}'::jsonb,'hist-1','confirmed',now(),'{"ok":true,"code":"confirmed","message":"ok"}'::jsonb)`,
    [compInactive.id, routerInactive.id],
  );

  const opA = await inviteAndActivate({
    name: "Operador A",
    username: "op.a",
    role: "company_member",
    companyId: compA.id,
    companyRole: "operator",
  });
  const viewerA = await inviteAndActivate({
    name: "Leitor A",
    username: "viewer.a",
    role: "company_member",
    companyId: compA.id,
    companyRole: "viewer",
  });
  const globalViewer = await inviteAndActivate({
    name: "Leitor Global",
    username: "viewer.global",
    role: "viewer",
  });

  // Global viewer -> 403 everywhere
  assert.equal(
    (await globalViewer.request(`/companies/${compA.id}/routers/${routerA.id}/operations`)).status,
    403,
  );
  assert.equal(
    (
      await globalViewer.request(
        `/companies/${compA.id}/routers/${routerA.id}/operations`,
        { type: "conntrack_clear", parameters: {}, idempotencyKey: "gv-1" },
      )
    ).status,
    403,
  );

  // Swapped IDs for BOTH operator A and legitimate viewer A MUST return 404 (not 403!), even with invalid body
  for (const clientReq of [opA.request, viewerA.request]) {
    assert.equal(
      (await clientReq(`/companies/${compA.id}/routers/${routerB.id}/operations`)).status,
      404,
    );
    assert.equal(
      (
        await clientReq(
          `/companies/${compA.id}/routers/${routerB.id}/operations`,
          {},
        )
      ).status,
      404,
    );
    assert.equal(
      (
        await clientReq(
          `/companies/${compA.id}/routers/${routerB.id}/operations`,
          { type: "conntrack_clear", parameters: {}, idempotencyKey: "swap-1" },
        )
      ).status,
      404,
    );
    assert.equal(
      (
        await clientReq(
          `/companies/${compB.id}/routers/${routerB.id}/operations`,
          { type: "conntrack_clear", parameters: {}, idempotencyKey: "swap-2" },
        )
      ).status,
      404,
    );
  }

  // Legitimate viewer A gets 200 on GET and 403 on valid companyA/routerA POST (even with invalid body)
  assert.equal(
    (await viewerA.request(`/companies/${compA.id}/routers/${routerA.id}/operations`)).status,
    200,
  );
  assert.equal(
    (
      await viewerA.request(
        `/companies/${compA.id}/routers/${routerA.id}/operations`,
        {},
      )
    ).status,
    403,
  );
  assert.equal(
    (
      await viewerA.request(
        `/companies/${compA.id}/routers/${routerA.id}/operations`,
        { type: "conntrack_clear", parameters: {}, idempotencyKey: "vw-1" },
      )
    ).status,
    403,
  );

  // Invalid pagination -> 400
  for (const badQuery of ["limit=0", "limit=101", "limit=abc", "offset=-1"]) {
    assert.equal(
      (
        await viewerA.request(
          `/companies/${compA.id}/routers/${routerA.id}/operations?${badQuery}`,
        )
      ).status,
      400,
    );
  }

  // Admin can consult history of inactive company/router, but cannot execute on it (409)
  const inactiveHist = await adminReq(
    `/companies/${compInactive.id}/routers/${routerInactive.id}/operations`,
  );
  assert.equal(inactiveHist.status, 200);
  assert.equal(inactiveHist.data.items.length, 1);
  assert.equal(
    (
      await adminReq(
        `/companies/${compInactive.id}/routers/${routerInactive.id}/operations`,
        { type: "conntrack_clear", parameters: {}, idempotencyKey: "inact-1" },
      )
    ).status,
    409,
  );

  // Strict parameter validation -> 400
  const invalidPayloads = [
    { type: "unknown", parameters: {}, idempotencyKey: "bad-1" },
    { type: "conntrack_clear", parameters: { extra: 1 }, idempotencyKey: "bad-2" },
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "   " },
    {
      type: "port_forward",
      parameters: {
        protocol: "icmp",
        externalPort: 8080,
        internalIp: "192.168.112.10",
        internalPort: 80,
      },
      idempotencyKey: "bad-3",
    },
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 70000,
        internalIp: "192.168.112.10",
        internalPort: 80,
      },
      idempotencyKey: "bad-4",
    },
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.10",
        internalPort: 80,
        unexpected: "x",
      },
      idempotencyKey: "bad-5",
    },
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "10.99.99.5",
        internalPort: 80,
      },
      idempotencyKey: "bad-6",
    },
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.255",
        internalPort: 80,
      },
      idempotencyKey: "bad-7",
    },
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.10",
        internalPort: 80,
        wan: "wan-unauthorized",
      },
      idempotencyKey: "bad-8",
    },
    {
      type: "dmz",
      parameters: { internalIp: "127.0.0.1" },
      idempotencyKey: "bad-9",
    },
  ];
  for (const payload of invalidPayloads) {
    const bad = await opA.request(
      `/companies/${compA.id}/routers/${routerA.id}/operations`,
      payload,
    );
    assert.equal(bad.status, 400, `expected 400 for ${payload.idempotencyKey}`);
  }

  // Execute all 3 action types cleanly via simulated adapter
  const resClear = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "ok-clear-1" },
  );
  assert.equal(resClear.status, 201);
  assert.equal(resClear.data.status, "confirmed");
  assert.equal(resClear.data.type, "conntrack_clear");
  assert.equal(resClear.data.idempotencyKey, undefined);
  assert.equal(resClear.data.resolution, null);
  assert.equal(resClear.data.result.ok, true);

  const resPf = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "TCP",
        externalPort: "8443",
        internalIp: "192.168.112.20",
        internalPort: 443,
      },
      idempotencyKey: "ok-pf-1",
    },
  );
  assert.equal(resPf.status, 201);
  assert.equal(resPf.data.status, "confirmed");
  assert.deepEqual(resPf.data.parameters, {
    protocol: "tcp",
    externalPort: 8443,
    internalIp: "192.168.112.20",
    internalPort: 443,
  });

  const resDmz = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "dmz",
      parameters: { internalIp: "192.168.112.50" },
      idempotencyKey: "ok-dmz-1",
    },
  );
  assert.equal(resDmz.status, 201);
  assert.equal(resDmz.data.status, "confirmed");

  // Verify structured DMZ previous_state persisted in DB
  const {
    rows: [dmzRow],
  } = await db.query("SELECT previous_state FROM router_operations WHERE id=$1", [
    resDmz.data.id,
  ]);
  assert.deepEqual(dmzRow.previous_state, {
    enabled: false,
    internalIp: null,
    wan: "wan1",
  });

  // Verify pagination and stable descending order
  const page = await viewerA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations?limit=2&offset=1`,
  );
  assert.equal(page.status, 200);
  assert.equal(page.data.total, 3);
  assert.equal(page.data.limit, 2);
  assert.equal(page.data.offset, 1);
  assert.deepEqual(
    page.data.items.map((item) => item.id),
    [resPf.data.id, resClear.data.id],
  );
  assert.ok(routerService.calls.some((c) => c.step === "verify"));

  // Check security_audit recorded operation events cleanly without secrets
  const { rows: auditRows } = await db.query(
    "SELECT action, result, target FROM security_audit WHERE action LIKE 'router.operation.%' ORDER BY id",
  );
  assert.ok(auditRows.some((r) => r.action === "router.operation.reserved"));
  assert.ok(
    auditRows.some(
      (r) => r.action === "router.operation.finished" && r.result === "confirmed",
    ),
  );

  // Stale strong auth blocks POST .../operations until reauth
  await db.query("UPDATE sessions SET strong_at=$1 WHERE user_id=$2", [
    Date.now() - 6 * 60000,
    opA.user.id,
  ]);
  const staleRes = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "stale-1" },
  );
  assert.equal(staleRes.status, 403);
  assert.equal((await opA.request("/auth/reauth", { password })).status, 200);
  const afterReauth = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "stale-1" },
  );
  assert.equal(afterReauth.status, 201);
  assert.equal(afterReauth.data.status, "confirmed");
});

test("idempotency replay survives config change, payload mismatch returns 409, and pre-send conflicts/errors fail without blocking", async (t) => {
  const {
    db,
    adminReq,
    inviteAndActivate,
    insertRouter,
    routerService,
  } = await setupHttpFixture(t);

  const compA = (await adminReq("/companies", { name: "Empresa Idemp" })).data;
  const routerA = await insertRouter({
    companyId: compA.id,
    wanTargets: ["wan1", "wan2"],
  });
  routerService.stateFor(routerA.id).wanTargets = ["wan1", "wan2"];

  const opA = await inviteAndActivate({
    name: "Op Idemp",
    username: "op.idemp",
    role: "company_member",
    companyId: compA.id,
    companyRole: "operator",
  });

  // Multi-WAN requires explicit wan
  const missingWan = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.30",
        internalPort: 80,
      },
      idempotencyKey: "pf-no-wan",
    },
  );
  assert.equal(missingWan.status, 400);

  // Success with explicit wan
  const first = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.30",
        internalPort: 80,
        wan: "wan1",
      },
      idempotencyKey: "pf-replay-1",
    },
  );
  assert.equal(first.status, 201);
  assert.equal(first.data.status, "confirmed");

  const execCountAfterFirst = routerService.calls.filter(
    (c) => c.step === "execute",
  ).length;

  // Mutate router config & invalidate connection test -> replay MUST still return existing operation!
  await db.query(
    "UPDATE routers SET config_version=2, connection_status='untested', connection_tested_version=NULL, active=false WHERE id=$1",
    [routerA.id],
  );
  const replay = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.30",
        internalPort: 80,
        wan: "wan1",
      },
      idempotencyKey: "pf-replay-1",
    },
  );
  assert.equal(replay.status, 200);
  assert.equal(replay.data.id, first.data.id);
  assert.equal(
    routerService.calls.filter((c) => c.step === "execute").length,
    execCountAfterFirst,
  );

  // Same key with different payload -> 409
  const mismatch = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8081,
        internalIp: "192.168.112.30",
        internalPort: 80,
        wan: "wan1",
      },
      idempotencyKey: "pf-replay-1",
    },
  );
  assert.equal(mismatch.status, 409);

  // New key while router is inactive/untested -> 409
  assert.equal(
    (
      await opA.request(
        `/companies/${compA.id}/routers/${routerA.id}/operations`,
        { type: "conntrack_clear", parameters: {}, idempotencyKey: "blocked-cfg" },
      )
    ).status,
    409,
  );

  // Restore valid router config & test rule conflict pre-send
  await db.query(
    "UPDATE routers SET active=true, connection_status='valid', connection_tested_version=2 WHERE id=$1",
    [routerA.id],
  );
  const conflict = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8080,
        internalIp: "192.168.112.31",
        internalPort: 8080,
        wan: "wan1",
      },
      idempotencyKey: "pf-conflict-1",
    },
  );
  assert.equal(conflict.status, 201);
  assert.equal(conflict.data.status, "failed");
  assert.equal(conflict.data.result.code, "rule_conflict");
  assert.equal(
    routerService.calls.filter((c) => c.step === "execute").length,
    execCountAfterFirst,
  );

  // Test DMZ conflict pre-send
  routerService.stateFor(routerA.id).dmz = {
    enabled: true,
    internalIp: "192.168.112.99",
    wan: "wan1",
  };
  const dmzConflict = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "dmz",
      parameters: { internalIp: "192.168.112.44", wan: "wan1" },
      idempotencyKey: "dmz-conflict-1",
    },
  );
  assert.equal(dmzConflict.status, 201);
  assert.equal(dmzConflict.data.status, "failed");
  assert.equal(dmzConflict.data.result.code, "dmz_conflict");

  // Test router-reported incompatible WAN/LAN -> failed pre-send
  routerService.stateFor(routerA.id).wanTargets = ["wan2"];
  const topoFail = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    {
      type: "dmz",
      parameters: { internalIp: "192.168.112.44", wan: "wan1" },
      idempotencyKey: "topo-fail-1",
    },
  );
  assert.equal(topoFail.status, 201);
  assert.equal(topoFail.data.status, "failed");
  assert.equal(topoFail.data.result.code, "topology_mismatch");

  // Test openTarget failure with sensitive secret text in raw error -> sanitized failed, non-blocking
  routerService.setOpenTarget(async () => {
    const err = new Error("SSH auth failed with password=supersecret-raw-token");
    err.code = "AUTH_FAILED";
    throw err;
  });
  const openFail = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "open-fail-1" },
  );
  assert.equal(openFail.status, 201);
  assert.equal(openFail.data.status, "failed");
  assert.equal(openFail.data.result.code, "auth_failed");
  assert.equal(
    JSON.stringify(openFail.data).includes("supersecret-raw-token"),
    false,
  );

  // Confirm failed attempts did NOT block subsequent operation
  routerService.setOpenTarget(null);
  const afterFails = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "after-fails-1" },
  );
  assert.equal(afterFails.status, 201);
  assert.equal(afterFails.data.status, "confirmed");
});

test("post-send failure/timeout becomes inconclusive, blocks new keys, and admin resolution preserves status and unblocks", async (t) => {
  const {
    db,
    admin,
    adminReq,
    inviteAndActivate,
    insertRouter,
    routerService,
  } = await setupHttpFixture(t, { operationTimeoutMs: 120 });

  const compA = (await adminReq("/companies", { name: "Empresa Inconc" })).data;
  const routerA = await insertRouter({ companyId: compA.id });
  const opA = await inviteAndActivate({
    name: "Op Inconc",
    username: "op.inconc",
    role: "company_member",
    companyId: compA.id,
    companyRole: "operator",
  });

  // Simulate post-send verify timeout / failure
  routerService.setOpenTarget(async () => ({
    async readState() {
      return {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["wan1"],
        portForwards: [],
        dmz: { enabled: false, internalIp: null, wan: null },
      };
    },
    async execute() {
      return { sent: true };
    },
    async verify(_req, { signal }) {
      await new Promise((_, reject) => {
        signal.addEventListener("abort", () => reject(new Error("timeout")), {
          once: true,
        });
      });
    },
    async close() {},
  }));

  const inc = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "inc-1" },
  );
  assert.equal(inc.status, 201);
  assert.equal(inc.data.status, "inconclusive");
  assert.equal(inc.data.resolution, null);

  // New key (even conntrack_clear) is blocked -> 409
  const blocked = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "inc-2" },
  );
  assert.equal(blocked.status, 409);

  // Replaying same key returns the existing inconclusive operation (200)
  const sameKey = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "inc-1" },
  );
  assert.equal(sameKey.status, 200);
  assert.equal(sameKey.data.id, inc.data.id);

  // Operator cannot resolve -> 403
  const opResolve = await opA.request(
    `/operations/${inc.data.id}/resolve`,
    { reason: "Sou operador" },
  );
  assert.equal(opResolve.status, 403);

  // Admin with stale strong auth -> 403
  await db.query("UPDATE sessions SET strong_at=$1 WHERE user_id=$2", [
    Date.now() - 6 * 60000,
    admin.user.id,
  ]);
  const staleResolve = await adminReq(`/operations/${inc.data.id}/resolve`, {
    reason: "Sessao antiga",
  });
  assert.equal(staleResolve.status, 403);

  // Admin reauthenticates (advance past previous TOTP step) and tries invalid reason -> 400
  await db.query("UPDATE users SET mfa_step=-1 WHERE id=$1", [admin.user.id]);
  const reauth = await adminReq("/auth/reauth", {
    password,
    code: await generate({ secret: admin.secret }),
  });
  assert.equal(reauth.status, 200);
  const badReason = await adminReq(`/operations/${inc.data.id}/resolve`, {
    reason: " ",
  });
  assert.equal(badReason.status, 400);
  for (const badOpId of ["abc", "0", "-1", "999999"]) {
    assert.equal(
      (await adminReq(`/operations/${badOpId}/resolve`, { reason: "Motivo valido" })).status,
      404,
    );
  }

  // Admin resolves inconclusive operation -> 200, keeps status 'inconclusive'
  const resolved = await adminReq(`/operations/${inc.data.id}/resolve`, {
    reason: "Confirmado manualmente no equipamento",
  });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.data.status, "inconclusive");
  assert.equal(resolved.data.resolution.resolvedBy, admin.user.id);
  assert.equal(
    resolved.data.resolution.reason,
    "Confirmado manualmente no equipamento",
  );
  assert.ok(resolved.data.resolution.resolvedAt);

  // Resolving again -> 409
  const resolveAgain = await adminReq(`/operations/${inc.data.id}/resolve`, {
    reason: "Repetido",
  });
  assert.equal(resolveAgain.status, 409);

  // New operation now succeeds after resolution
  routerService.setOpenTarget(null);
  const afterResolve = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "inc-2" },
  );
  assert.equal(afterResolve.status, 201);
  assert.equal(afterResolve.data.status, "confirmed");

  // Cannot resolve a confirmed operation -> 409
  const resolveConfirmed = await adminReq(
    `/operations/${afterResolve.data.id}/resolve`,
    { reason: "Tentativa indevida" },
  );
  assert.equal(resolveConfirmed.status, 409);
});

test("concurrency, beforeRouterUpdate 409 lock, and reconcileInterrupted skips live ops and never re-sends orphans", async (t) => {
  const {
    db,
    adminReq,
    inviteAndActivate,
    insertRouter,
    operations,
    routerService,
  } = await setupHttpFixture(t);

  const compA = (await adminReq("/companies", { name: "Empresa Conc" })).data;
  const routerA = await insertRouter({ companyId: compA.id });
  const routerB = await insertRouter({ companyId: compA.id, name: "Router B" });
  const opA = await inviteAndActivate({
    name: "Op Conc",
    username: "op.conc",
    role: "company_member",
    companyId: compA.id,
    companyRole: "operator",
  });

  // Hold routerA execution open in-flight
  let releaseExecute;
  let signalEnteredExecute;
  const enteredExecute = new Promise((r) => {
    signalEnteredExecute = r;
  });
  const waitExecute = new Promise((r) => {
    releaseExecute = r;
  });

  let executeCount = 0;
  routerService.setOpenTarget(async (routerRow) => {
    if (routerRow.id === routerA.id) {
      return {
        async readState() {
          return {
            lanNetworks: ["192.168.112.0/24"],
            wanTargets: ["wan1"],
            portForwards: [],
            dmz: { enabled: false, internalIp: null, wan: null },
          };
        },
        async execute() {
          executeCount++;
          signalEnteredExecute();
          await waitExecute;
          return { clearedCount: 3 };
        },
        async verify() {
          return { verified: true };
        },
        async close() {},
      };
    }
    throw new Error("unexpected router");
  });

  const inFlightPromise = opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "live-1" },
  );
  await enteredExecute;

  // Concurrent same-key request while live-1 is still running returns running row without executing twice
  const sameKeyConcurrent = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "live-1" },
  );
  assert.equal(sameKeyConcurrent.status, 200);
  assert.equal(sameKeyConcurrent.data.status, "running");
  assert.equal(executeCount, 1);

  // Concurrent new key on same router returns 409 immediately
  const secondKey = await opA.request(
    `/companies/${compA.id}/routers/${routerA.id}/operations`,
    { type: "conntrack_clear", parameters: {}, idempotencyKey: "live-2" },
  );
  assert.equal(secondKey.status, 409);

  // beforeRouterUpdate inside inventory update transaction returns 409 while op is running
  await assert.rejects(
    db.transaction(async (tx) => {
      await tx.query("SELECT id FROM routers WHERE company_id=$1 AND id=$2 FOR UPDATE", [
        compA.id,
        routerA.id,
      ]);
      await operations.beforeRouterUpdate({
        tx,
        companyId: compA.id,
        routerId: routerA.id,
      });
    }),
    (err) => err.status === 409,
  );

  // Seed orphaned 'running' operations on routerB (simulating crashed worker processes):
  // 1) orphaned conntrack_clear -> must become inconclusive (even if conntrack is 0!)
  const {
    rows: [orphanClear],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
     VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'orphan-clear','running') RETURNING id`,
    [compA.id, routerB.id, opA.user.id],
  );
  // Temporarily allow a second running row? No, partial index allows 1 running per router; test one per router or sequentially.
  let verifyOnlyCount = 0;
  let orphanExecuteCount = 0;
  routerService.setOpenTarget(async (routerRow) => {
    if (routerRow.id === routerB.id) {
      return {
        async readState() {
          return {
            lanNetworks: ["192.168.112.0/24"],
            wanTargets: ["wan1"],
            portForwards: [],
            dmz: { enabled: false, internalIp: null, wan: null },
            conntrackEntries: 0,
          };
        },
        async execute() {
          orphanExecuteCount++;
          throw new Error("reconcileInterrupted must NEVER call execute");
        },
        async verify() {
          verifyOnlyCount++;
          return { verified: true };
        },
        async close() {},
      };
    }
    throw new Error("should not open routerA during live op");
  });

  // reconcileInterrupted MUST skip live routerA and convert orphanClear on routerB to inconclusive
  const rec1 = await operations.reconcileInterrupted();
  assert.equal(rec1.inconclusive, 1);
  assert.equal(rec1.confirmed, 0);
  assert.equal(orphanExecuteCount, 0);

  const {
    rows: [orphanClearAfter],
  } = await db.query("SELECT status, finished_at FROM router_operations WHERE id=$1", [
    orphanClear.id,
  ]);
  assert.equal(orphanClearAfter.status, "inconclusive");
  assert.ok(orphanClearAfter.finished_at);

  // Resolve orphanClear, then test orphaned port_forward where safe read confirms it
  await adminReq(`/operations/${orphanClear.id}/resolve`, {
    reason: "Liberando para próximo teste de reconciliação",
  });
  const {
    rows: [orphanPf],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at)
     VALUES($1,$2,$3,1,'port_forward','{"protocol":"tcp","externalPort":9000,"internalIp":"192.168.112.15","internalPort":9000}'::jsonb,'orphan-pf','running',now()) RETURNING id`,
    [compA.id, routerB.id, opA.user.id],
  );
  const rec2 = await operations.reconcileInterrupted();
  assert.equal(rec2.confirmed, 1);
  assert.equal(verifyOnlyCount, 1);
  assert.equal(orphanExecuteCount, 0);
  const {
    rows: [orphanPfAfter],
  } = await db.query("SELECT status FROM router_operations WHERE id=$1", [
    orphanPf.id,
  ]);
  assert.equal(orphanPfAfter.status, "confirmed");

  // Orphan DMZ when verify returns false becomes inconclusive and blocks new ops
  routerService.setOpenTarget(async (routerRow) => {
    if (routerRow.id === routerB.id) {
      return {
        async execute() {
          orphanExecuteCount++;
          throw new Error("must never execute");
        },
        async verify() {
          return { verified: false };
        },
        async close() {},
      };
    }
    throw new Error("should not open routerA during live op");
  });
  const {
    rows: [orphanDmz],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at)
     VALUES($1,$2,$3,1,'dmz','{"internalIp":"192.168.112.55"}'::jsonb,'orphan-dmz','running',now()) RETURNING id`,
    [compA.id, routerB.id, opA.user.id],
  );
  const rec3 = await operations.reconcileInterrupted();
  assert.equal(rec3.inconclusive, 1);
  assert.equal(orphanExecuteCount, 0);
  const {
    rows: [orphanDmzAfter],
  } = await db.query("SELECT status FROM router_operations WHERE id=$1", [
    orphanDmz.id,
  ]);
  assert.equal(orphanDmzAfter.status, "inconclusive");

  // Release live operation on routerA and confirm it finishes as confirmed
  releaseExecute();
  const liveFinished = await inFlightPromise;
  assert.equal(liveFinished.status, 201);
  assert.equal(liveFinished.data.status, "confirmed");
  assert.equal(executeCount, 1);

  // Now beforeRouterUpdate succeeds
  await db.transaction(async (tx) => {
    await operations.beforeRouterUpdate({
      tx,
      companyId: compA.id,
      routerId: routerA.id,
    });
  });
});
