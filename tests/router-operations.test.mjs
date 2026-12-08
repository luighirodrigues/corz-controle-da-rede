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

function createOperationsApp({
  db,
  config,
  routerService,
  operationTimeoutMs = 5000,
  liveSessionTimeoutMs = null,
}) {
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
    liveSessionTimeoutMs,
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
      const findPortForward = (req) =>
        st.portForwards.find(
          (rule) =>
            rule.protocol === req.parameters.protocol &&
            rule.externalPort === req.parameters.externalPort &&
            rule.internalIp === req.parameters.internalIp &&
            rule.internalPort === req.parameters.internalPort &&
            rule.wan === req.wan,
        );
      const dmzMatches = (req) =>
        st.dmz?.enabled === true &&
        st.dmz?.internalIp === req.parameters.internalIp &&
        st.dmz?.wan === req.wan;
      const ruleNotFound = () =>
        Object.assign(new Error("Regra inexistente."), {
          code: "RULE_NOT_FOUND",
          preSend: true,
        });
      return {
        async readState(req, { signal } = {}) {
          if (signal?.aborted) throw new Error("aborted");
          calls.push({ step: "readState", routerId: routerRow.id, type: req.type });
          if (req.type === "port_forward_remove") {
            const rule = findPortForward(req);
            if (!rule) throw ruleNotFound();
            return {
              ...structuredClone(st),
              removal: {
                snapshot: {
                  kind: "port_forward",
                  wan: req.wan,
                  protocol: rule.protocol,
                  externalPort: rule.externalPort,
                  internalIp: rule.internalIp,
                  internalPort: rule.internalPort,
                  comment: "corz-panel:pf:v1;fake",
                  ruleId: "*A1",
                },
              },
            };
          }
          if (req.type === "dmz_remove") {
            if (!dmzMatches(req)) throw ruleNotFound();
            return {
              ...structuredClone(st),
              removal: {
                snapshot: {
                  kind: "dmz",
                  wan: req.wan,
                  internalIp: req.parameters.internalIp,
                  comment: "corz-panel:dmz:v1;fake",
                  ruleId: "*B1",
                  managementExceptions: [
                    { port: 443, comment: "corz-panel:dmz-mgmt-exclude:v1;fake", ruleId: "*C1" },
                  ],
                },
              },
            };
          }
          return structuredClone(st);
        },
        async listManagedRules(request, { signal } = {}) {
          if (signal?.aborted) throw new Error("aborted");
          calls.push({
            step: "listManagedRules",
            routerId: routerRow.id,
            wanTargets: request?.wanTargets,
          });
          if (st.listError) throw st.listError;
          if (st.listDelayMs) {
            await new Promise((resolve, reject) => {
              const timer = setTimeout(resolve, st.listDelayMs);
              signal?.addEventListener(
                "abort",
                () => {
                  clearTimeout(timer);
                  reject(Object.assign(new Error("abortado"), { name: "AbortError" }));
                },
                { once: true },
              );
            });
          }
          return {
            portForwards: st.portForwards.map((rule) => ({ ...rule })),
            dmz:
              st.dmz?.enabled === true
                ? [{ internalIp: st.dmz.internalIp, wan: st.dmz.wan }]
                : [],
            divergent: st.divergent ?? 0,
          };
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
          if (req.type === "port_forward_remove") {
            const rule = findPortForward(req);
            if (!rule) throw ruleNotFound();
            if (!st.ackWithoutEffect) {
              st.portForwards.splice(st.portForwards.indexOf(rule), 1);
            }
            return { applied: true, ruleId: "*A1" };
          }
          if (req.type === "dmz_remove") {
            if (!dmzMatches(req)) throw ruleNotFound();
            if (!st.ackWithoutEffect) {
              st.dmz = { enabled: false, internalIp: null, wan: null };
            }
            return { applied: true, ruleId: "*B1", removedExceptionIds: ["*C1"] };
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
          if (req.type === "port_forward_remove") {
            return { verified: findPortForward(req) === undefined };
          }
          if (req.type === "dmz_remove") {
            return { verified: !dmzMatches(req) };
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

async function setupHttpFixture(
  t,
  { routerService, operationTimeoutMs = 5000, liveSessionTimeoutMs = null } = {},
) {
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
    liveSessionTimeoutMs,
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
      "006-router-operation-removals.sql",
      "007-security-audit-detail.sql",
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
  // 1) orphaned conntrack_clear (já enviada: dispatched_at) -> must become inconclusive (even if conntrack is 0!)
  const {
    rows: [orphanClear],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at)
     VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'orphan-clear','running',now()) RETURNING id`,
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

// ---------------------------------------------------------------------------
// Desfazer: remoção de redirecionamento de porta e desativação de DMZ
// ---------------------------------------------------------------------------

const ALL_ACTIONS = [
  "conntrack_clear",
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
];
const PF_PARAMS = Object.freeze({
  protocol: "tcp",
  externalPort: 8443,
  internalIp: "192.168.112.20",
  internalPort: 443,
  wan: "wan1",
});
const DMZ_PARAMS = Object.freeze({ internalIp: "192.168.112.50", wan: "wan1" });
const opsPath = (companyId, routerId) =>
  `/companies/${companyId}/routers/${routerId}/operations`;
const rulesPath = (companyId, routerId) =>
  `/companies/${companyId}/routers/${routerId}/managed-rules`;

async function setupRemovalFixture(t, options = {}) {
  const fixture = await setupHttpFixture(t, options);
  const { adminReq, inviteAndActivate, insertRouter } = fixture;
  const company = (await adminReq("/companies", { name: "Empresa Desfazer" })).data;
  const router = await insertRouter({
    companyId: company.id,
    name: "hEX bancada",
    availableActions: ALL_ACTIONS,
  });
  const operator = await inviteAndActivate({
    name: "Operador",
    username: "op.desfazer",
    role: "company_member",
    companyId: company.id,
    companyRole: "operator",
  });
  const viewer = await inviteAndActivate({
    name: "Leitor",
    username: "viewer.desfazer",
    role: "company_member",
    companyId: company.id,
    companyRole: "viewer",
  });
  const state = fixture.routerService.stateFor(router.id);
  return { ...fixture, company, router, operator, viewer, state };
}

const countStep = (service, step) => service.calls.filter((c) => c.step === step).length;

test("incremental migration 006 widens the type CHECK without losing operations", async (t) => {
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
      "004-router-operations.sql",
      "005-router-diagnostics.sql",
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
      rows: [company],
    } = await client.query("INSERT INTO companies(name) VALUES('Empresa') RETURNING id");
    const {
      rows: [router],
    } = await client.query(
      "INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username) VALUES($1,'RB','mikrotik','RB750Gr3','10.0.0.2',443,'https','u') RETURNING id",
      [company.id],
    );
    const insert = (type, key, parameters = "{}") =>
      client.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,finished_at,result)
         VALUES($1,$2,$3,1,$4,$5::jsonb,$6,'confirmed',now(),'{"ok":true,"code":"confirmed","message":"ok"}'::jsonb)
         RETURNING id`,
        [company.id, router.id, user.id, type, parameters, key],
      );
    // Antes da 006 só existem três tipos.
    await insert("conntrack_clear", "antiga-1");
    await insert(
      "port_forward",
      "antiga-2",
      '{"protocol":"tcp","externalPort":80,"internalIp":"10.0.0.9","internalPort":80}',
    );
    await insert("dmz", "antiga-3", '{"internalIp":"10.0.0.9"}');
    await client.query("SAVEPOINT antes_da_006");
    await assert.rejects(
      insert("port_forward_remove", "antes-da-006"),
      (error) => error.code === "23514",
    );
    await client.query("ROLLBACK TO SAVEPOINT antes_da_006");
    await client.query("COMMIT");

    const applied = await migrateSchema({ client });
    assert.deepEqual(applied.applied, [
      "006-router-operation-removals.sql",
      "007-security-audit-detail.sql",
    ]);
    assert.deepEqual((await migrateSchema({ client })).applied, []);

    const { rows: kept } = await client.query(
      "SELECT type, idempotency_key FROM router_operations ORDER BY id",
    );
    assert.deepEqual(
      kept.map((row) => [row.type, row.idempotency_key]),
      [
        ["conntrack_clear", "antiga-1"],
        ["port_forward", "antiga-2"],
        ["dmz", "antiga-3"],
      ],
      "nenhuma operação anterior se perde",
    );

    await insert("port_forward_remove", "nova-1");
    await insert("dmz_remove", "nova-2");
    await assert.rejects(
      insert("firewall_flush", "invalido"),
      (error) => error.code === "23514",
    );
    const {
      rows: [{ total }],
    } = await client.query("SELECT count(*)::int AS total FROM router_operations");
    assert.equal(total, 5);
  } finally {
    client.release();
  }
});

test("removal flows: remove port forward and deactivate DMZ confirm by positive read, replay idempotently and audit", async (t) => {
  const { db, company, router, operator, viewer, state, routerService } =
    await setupRemovalFixture(t);
  const url = opsPath(company.id, router.id);

  // Cria pelo fluxo normal e depois desfaz.
  const created = await operator.request(url, {
    type: "port_forward",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-criar",
  });
  assert.equal(created.status, 201);
  assert.equal(created.data.status, "confirmed");
  const createdDmz = await operator.request(url, {
    type: "dmz",
    parameters: DMZ_PARAMS,
    idempotencyKey: "dmz-criar",
  });
  assert.equal(createdDmz.status, 201);
  assert.equal(state.portForwards.length, 1);
  assert.equal(state.dmz.enabled, true);

  const removed = await operator.request(url, {
    type: "port_forward_remove",
    parameters: { ...PF_PARAMS, protocol: "TCP", externalPort: "8443" },
    idempotencyKey: "pf-remover",
  });
  assert.equal(removed.status, 201);
  assert.equal(removed.data.status, "confirmed");
  assert.equal(removed.data.type, "port_forward_remove");
  assert.deepEqual(removed.data.parameters, PF_PARAMS);
  assert.equal(removed.data.result.ok, true);
  assert.equal(removed.data.result.message, "Redirecionamento de porta removido e verificado.");
  assert.equal(removed.data.idempotencyKey, undefined);
  assert.equal(state.portForwards.length, 0);

  const {
    rows: [pfRow],
  } = await db.query(
    "SELECT status, dispatched_at, previous_state FROM router_operations WHERE id=$1",
    [removed.data.id],
  );
  assert.equal(pfRow.status, "confirmed");
  assert.ok(pfRow.dispatched_at, "marco durável gravado antes do envio");
  assert.equal(pfRow.previous_state.kind, "port_forward");
  assert.equal(pfRow.previous_state.externalPort, 8443);
  assert.equal(pfRow.previous_state.wan, "wan1");
  assert.match(pfRow.previous_state.comment, /^corz-panel:pf:v1;/);

  const dmzRemoved = await operator.request(url, {
    type: "dmz_remove",
    parameters: DMZ_PARAMS,
    idempotencyKey: "dmz-remover",
  });
  assert.equal(dmzRemoved.status, 201);
  assert.equal(dmzRemoved.data.status, "confirmed");
  assert.equal(dmzRemoved.data.result.message, "DMZ desativada e verificada.");
  assert.equal(state.dmz.enabled, false);
  const {
    rows: [dmzRow],
  } = await db.query("SELECT previous_state, dispatched_at FROM router_operations WHERE id=$1", [
    dmzRemoved.data.id,
  ]);
  assert.ok(dmzRow.dispatched_at);
  assert.equal(dmzRow.previous_state.kind, "dmz");
  assert.equal(dmzRow.previous_state.internalIp, "192.168.112.50");
  assert.deepEqual(
    dmzRow.previous_state.managementExceptions.map((item) => item.port),
    [443],
  );

  // Repetir a mesma chave devolve a operação existente sem executar de novo.
  const executesBefore = countStep(routerService, "execute");
  const replay = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-remover",
  });
  assert.equal(replay.status, 200);
  assert.equal(replay.data.id, removed.data.id);
  assert.equal(countStep(routerService, "execute"), executesBefore);

  // Mesma chave com outro payload (ou outro tipo) é conflito.
  assert.equal(
    (
      await operator.request(url, {
        type: "port_forward_remove",
        parameters: { ...PF_PARAMS, externalPort: 8444 },
        idempotencyKey: "pf-remover",
      })
    ).status,
    409,
  );
  assert.equal(
    (
      await operator.request(url, {
        type: "dmz_remove",
        parameters: DMZ_PARAMS,
        idempotencyKey: "pf-remover",
      })
    ).status,
    409,
  );

  // O histórico mostra as duas remoções com os parâmetros que o painel exibe.
  const history = await viewer.request(`${url}?limit=10`);
  assert.equal(history.status, 200);
  assert.deepEqual(
    history.data.items.map((item) => item.type),
    ["dmz_remove", "port_forward_remove", "dmz", "port_forward"],
  );
  assert.deepEqual(history.data.items[0].parameters, DMZ_PARAMS);

  const { rows: audits } = await db.query(
    "SELECT action, result, target FROM security_audit WHERE action LIKE 'router.operation.%' ORDER BY id",
  );
  assert.equal(audits.filter((row) => row.action === "router.operation.reserved").length, 4);
  assert.equal(
    audits.filter((row) => row.action === "router.operation.finished" && row.result === "confirmed")
      .length,
    4,
  );
  assert.equal(JSON.stringify(audits).includes("corz-panel"), false, "auditoria não carrega o retrato da regra");
});

test("removal: missing rule fails before sending, never sets dispatched_at and does not block the router", async (t) => {
  const { db, company, router, operator, state, routerService } = await setupRemovalFixture(t);
  const url = opsPath(company.id, router.id);

  const executesBefore = countStep(routerService, "execute");
  for (const [type, parameters, key] of [
    ["port_forward_remove", PF_PARAMS, "pf-sumiu"],
    ["dmz_remove", DMZ_PARAMS, "dmz-sumiu"],
  ]) {
    const missing = await operator.request(url, { type, parameters, idempotencyKey: key });
    assert.equal(missing.status, 201);
    assert.equal(missing.data.status, "failed");
    assert.equal(missing.data.result.code, "rule_not_found");
    assert.match(missing.data.result.message, /não existe mais/);
    const {
      rows: [row],
    } = await db.query("SELECT dispatched_at, previous_state FROM router_operations WHERE id=$1", [
      missing.data.id,
    ]);
    assert.equal(row.dispatched_at, null);
    assert.equal(row.previous_state, null);
  }
  assert.equal(countStep(routerService, "execute"), executesBefore, "nada foi enviado ao equipamento");

  // Leitura que não devolve o retrato da regra também falha antes do envio.
  routerService.setOpenTarget(async () => ({
    async readState() {
      return { lanNetworks: ["192.168.112.0/24"], wanTargets: ["wan1"] };
    },
    async execute() {
      throw new Error("execute não pode ser chamado");
    },
    async verify() {
      throw new Error("verify não pode ser chamado");
    },
    async close() {},
  }));
  const noSnapshot = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-sem-retrato",
  });
  assert.equal(noSnapshot.data.status, "failed");
  assert.equal(noSnapshot.data.result.code, "rule_not_found");

  // Retrato de outra regra (porta diferente) também não passa.
  routerService.setOpenTarget(async () => ({
    async readState() {
      return {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["wan1"],
        removal: {
          snapshot: {
            kind: "port_forward",
            wan: "wan1",
            protocol: "tcp",
            externalPort: 9999,
            internalIp: PF_PARAMS.internalIp,
            internalPort: PF_PARAMS.internalPort,
            comment: "corz-panel:pf:v1;outra",
            ruleId: "*A9",
          },
        },
      };
    },
    async execute() {
      throw new Error("execute não pode ser chamado");
    },
    async close() {},
  }));
  const wrongSnapshot = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-retrato-errado",
  });
  assert.equal(wrongSnapshot.data.status, "failed");
  assert.equal(wrongSnapshot.data.result.code, "rule_not_found");

  // Falhas antes do envio não bloqueiam: com a regra de volta, a remoção funciona.
  routerService.setOpenTarget(null);
  state.portForwards.push({ ...PF_PARAMS });
  const retry = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-de-novo",
  });
  assert.equal(retry.status, 201);
  assert.equal(retry.data.status, "confirmed");
});

test("removal: ACK without effect becomes inconclusive and blocks the router until it is resolved", async (t) => {
  const { db, company, router, operator, state } = await setupRemovalFixture(t);
  const url = opsPath(company.id, router.id);
  state.portForwards.push({ ...PF_PARAMS });
  state.ackWithoutEffect = true;

  const sent = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-ack-sem-efeito",
  });
  assert.equal(sent.status, 201);
  assert.equal(sent.data.status, "inconclusive");
  assert.equal(sent.data.result.code, "verification_failed");
  const {
    rows: [row],
  } = await db.query("SELECT dispatched_at, previous_state FROM router_operations WHERE id=$1", [
    sent.data.id,
  ]);
  assert.ok(row.dispatched_at);
  assert.equal(row.previous_state.kind, "port_forward");
  assert.equal(state.portForwards.length, 1, "a regra continua no equipamento");

  const blocked = await operator.request(url, {
    type: "dmz_remove",
    parameters: DMZ_PARAMS,
    idempotencyKey: "dmz-bloqueada",
  });
  assert.equal(blocked.status, 409);
  assert.match(blocked.data.error, /inconclusiva/);
  const {
    rows: [{ total }],
  } = await db.query("SELECT count(*)::int AS total FROM router_operations");
  assert.equal(total, 1, "o pedido bloqueado não cria operação");

  // Depois da resolução (fluxo administrativo coberto em outro teste), a remoção volta a funcionar.
  await db.query(
    "UPDATE router_operations SET resolved_at=now(), resolved_by=$1, resolution_reason='Conferido no equipamento' WHERE id=$2",
    [operator.user.id, sent.data.id],
  );
  state.ackWithoutEffect = false;
  const again = await operator.request(url, {
    type: "port_forward_remove",
    parameters: PF_PARAMS,
    idempotencyKey: "pf-depois-da-resolucao",
  });
  assert.equal(again.status, 201);
  assert.equal(again.data.status, "confirmed");
  assert.equal(state.portForwards.length, 0);
});

test("removal permissions: viewer cannot post but can list, swapped IDs return 404, unpublished action returns 409, strong auth required", async (t) => {
  const {
    db,
    adminReq,
    inviteAndActivate,
    insertRouter,
    company,
    router,
    operator,
    viewer,
    state,
    routerService,
  } = await setupRemovalFixture(t);
  state.portForwards.push({ ...PF_PARAMS });
  const url = opsPath(company.id, router.id);
  const body = (key) => ({ type: "port_forward_remove", parameters: PF_PARAMS, idempotencyKey: key });

  // Leitor da empresa: 403 até com corpo inválido; consulta liberada.
  assert.equal((await viewer.request(url, body("leitor-1"))).status, 403);
  assert.equal((await viewer.request(url, {})).status, 403);
  assert.equal((await viewer.request(rulesPath(company.id, router.id))).status, 200);

  // Leitor global: nunca.
  const globalViewer = await inviteAndActivate({
    name: "Leitor Global",
    username: "viewer.global.d",
    role: "viewer",
  });
  assert.equal((await globalViewer.request(url, body("global-1"))).status, 403);
  assert.equal((await globalViewer.request(rulesPath(company.id, router.id))).status, 403);

  // IDs trocados entre empresas: 404 antes de qualquer outra regra.
  const otherCompany = (await adminReq("/companies", { name: "Outra empresa" })).data;
  const otherRouter = await insertRouter({
    companyId: otherCompany.id,
    availableActions: ALL_ACTIONS,
  });
  for (const client of [operator.request, viewer.request]) {
    assert.equal((await client(opsPath(company.id, otherRouter.id), body("troca-1"))).status, 404);
    assert.equal((await client(opsPath(otherCompany.id, router.id), body("troca-2"))).status, 404);
    assert.equal((await client(rulesPath(company.id, otherRouter.id))).status, 404);
    assert.equal((await client(rulesPath(otherCompany.id, router.id))).status, 404);
    assert.equal((await client(rulesPath(company.id, 999999))).status, 404);
  }
  assert.equal(
    countStep(routerService, "listManagedRules"),
    1,
    "só a leitura legítima do leitor abre o equipamento",
  );

  // Validação: a WAN é obrigatória na remoção.
  const { wan: _wan, ...withoutWan } = PF_PARAMS;
  assert.equal(
    (await operator.request(url, { type: "port_forward_remove", parameters: withoutWan, idempotencyKey: "sem-wan" })).status,
    400,
  );
  assert.equal(
    (await operator.request(url, { type: "dmz_remove", parameters: { internalIp: "192.168.112.50" }, idempotencyKey: "sem-wan-2" })).status,
    400,
  );
  assert.equal(
    (await operator.request(url, { type: "port_forward_remove", parameters: { ...PF_PARAMS, wan: "wan9" }, idempotencyKey: "wan-nao-autorizada" })).status,
    400,
  );
  assert.equal(
    (await operator.request(url, { type: "dmz_remove", parameters: { ...DMZ_PARAMS, extra: 1 }, idempotencyKey: "extra" })).status,
    400,
  );

  // Ação despublicada: 409 sem abrir o equipamento.
  const opens = countStep(routerService, "openTarget");
  routerService.setActionsFor(() => ["conntrack_clear", "port_forward", "dmz"]);
  const unpublished = await operator.request(url, body("despublicada"));
  assert.equal(unpublished.status, 409);
  assert.match(unpublished.data.error, /não disponível/);
  assert.equal(countStep(routerService, "openTarget"), opens);
  routerService.setActionsFor(null);

  // Reautenticação forte vencida: 403 até reautenticar.
  await db.query("UPDATE sessions SET strong_at=$1 WHERE user_id=$2", [
    Date.now() - 6 * 60000,
    operator.user.id,
  ]);
  assert.equal((await operator.request(url, body("sessao-velha"))).status, 403);
  assert.equal(state.portForwards.length, 1);
  assert.equal((await operator.request("/auth/reauth", { password })).status, 200);
  const afterReauth = await operator.request(url, body("sessao-velha"));
  assert.equal(afterReauth.status, 201);
  assert.equal(afterReauth.data.status, "confirmed");
  assert.equal(state.portForwards.length, 0);

  // A listagem não exige reautenticação forte, mesmo com a sessão antiga.
  await db.query("UPDATE sessions SET strong_at=$1 WHERE user_id=$2", [
    Date.now() - 6 * 60000,
    viewer.user.id,
  ]);
  assert.equal((await viewer.request(rulesPath(company.id, router.id))).status, 200);
});

test("removal: running or unresolved inconclusive operation blocks new removals but never the listing", async (t) => {
  const { db, company, router, operator, viewer, state, routerService } =
    await setupRemovalFixture(t);
  const url = opsPath(company.id, router.id);
  state.portForwards.push({ ...PF_PARAMS });
  state.dmz = { enabled: true, internalIp: DMZ_PARAMS.internalIp, wan: "wan1" };

  const {
    rows: [pending],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
     VALUES($1,$2,$3,1,'conntrack_clear','{}'::jsonb,'pendente','running') RETURNING id`,
    [company.id, router.id, operator.user.id],
  );
  for (const [type, parameters, key] of [
    ["port_forward_remove", PF_PARAMS, "bloq-pf"],
    ["dmz_remove", DMZ_PARAMS, "bloq-dmz"],
  ]) {
    const running = await operator.request(url, { type, parameters, idempotencyKey: key });
    assert.equal(running.status, 409);
    assert.match(running.data.error, /em execução/);
  }
  const listedWhileRunning = await viewer.request(rulesPath(company.id, router.id));
  assert.equal(listedWhileRunning.status, 200);
  assert.equal(listedWhileRunning.data.available, true);
  assert.equal(listedWhileRunning.data.portForwards.length, 1);

  await db.query(
    "UPDATE router_operations SET status='inconclusive', finished_at=now() WHERE id=$1",
    [pending.id],
  );
  const inconclusive = await operator.request(url, {
    type: "dmz_remove",
    parameters: DMZ_PARAMS,
    idempotencyKey: "bloq-dmz-2",
  });
  assert.equal(inconclusive.status, 409);
  assert.match(inconclusive.data.error, /inconclusiva/);
  assert.equal((await viewer.request(rulesPath(company.id, router.id))).status, 200);
  assert.equal(countStep(routerService, "execute"), 0);
  assert.equal(state.dmz.enabled, true, "nada foi desativado");
  assert.equal(state.portForwards.length, 1);
});

test("managed-rules endpoint: read-only live listing, unavailable devices, sanitized errors and timeout", async (t) => {
  const { db, adminReq, insertRouter, company, router, viewer, operator, state, routerService } =
    await setupRemovalFixture(t, { operationTimeoutMs: 150 });
  const url = rulesPath(company.id, router.id);
  const operationRows = async () =>
    (await db.query("SELECT count(*)::int AS total FROM router_operations")).rows[0].total;

  state.portForwards.push({ ...PF_PARAMS });
  state.dmz = { enabled: true, internalIp: DMZ_PARAMS.internalIp, wan: "wan1" };
  state.divergent = 2;
  const listed = await viewer.request(url);
  assert.equal(listed.status, 200);
  assert.equal(listed.data.available, true);
  assert.deepEqual(listed.data.portForwards, [PF_PARAMS]);
  assert.deepEqual(listed.data.dmz, [DMZ_PARAMS]);
  assert.equal(listed.data.divergent, 2);
  assert.match(listed.data.readAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(await operationRows(), 0, "a leitura nunca cria operação");
  assert.equal(countStep(routerService, "execute"), 0);
  assert.equal(countStep(routerService, "close"), 1, "o alvo é sempre fechado");
  const listCall = routerService.calls.find((c) => c.step === "listManagedRules");
  assert.deepEqual(listCall.wanTargets, ["wan1"]);
  const { rows: auditRows } = await db.query(
    "SELECT action FROM security_audit WHERE action LIKE 'router.operation.%'",
  );
  assert.deepEqual(auditRows, [], "listagem não gera trilha de operação");

  // O operador e o admin também leem.
  assert.equal((await operator.request(url)).status, 200);
  assert.equal((await adminReq(url)).status, 200);

  // Sem NAT publicado (só conntrack): indisponível, sem abrir o equipamento.
  const conntrackOnly = await insertRouter({
    companyId: company.id,
    name: "Só conntrack",
    host: "10.20.0.9",
    availableActions: ["conntrack_clear"],
  });
  const opensBefore = countStep(routerService, "openTarget");
  const unavailable = await viewer.request(rulesPath(company.id, conntrackOnly.id));
  assert.equal(unavailable.status, 200);
  assert.deepEqual(unavailable.data, {
    available: false,
    portForwards: [],
    dmz: [],
    divergent: 0,
    readAt: null,
  });
  assert.equal(countStep(routerService, "openTarget"), opensBefore);

  // Equipamento inativo e topologia sem WAN: também indisponível, sem erro técnico.
  const inactive = await insertRouter({
    companyId: company.id,
    name: "Inativo",
    host: "10.20.0.10",
    active: false,
    availableActions: ALL_ACTIONS,
  });
  assert.equal((await adminReq(rulesPath(company.id, inactive.id))).data.available, false);
  const noWan = await insertRouter({
    companyId: company.id,
    name: "Sem WAN",
    host: "10.20.0.11",
    wanTargets: [],
    availableActions: ALL_ACTIONS,
  });
  assert.equal((await viewer.request(rulesPath(company.id, noWan.id))).data.available, false);
  assert.equal(countStep(routerService, "openTarget"), opensBefore);

  // Alvo sem suporte a listagem: erro sanitizado.
  routerService.setOpenTarget(async () => ({
    async close() {
      routerService.calls.push({ step: "close" });
    },
  }));
  const noSupport = await viewer.request(url);
  assert.equal(noSupport.status, 502);

  // Erro do equipamento com segredo no texto: resposta sanitizada.
  routerService.setOpenTarget(null);
  state.listError = Object.assign(new Error("auth failed password=segredo-bruto 10.20.0.1"), {
    code: "AUTH_FAILED",
  });
  const failed = await viewer.request(url);
  assert.equal(failed.status, 502);
  assert.equal(JSON.stringify(failed.data).includes("segredo-bruto"), false);
  assert.equal(JSON.stringify(failed.data).includes("10.20.0.1"), false);
  assert.ok(failed.data.error.length > 0);
  delete state.listError;

  // Equipamento lento: respeita o tempo limite configurado.
  state.listDelayMs = 5000;
  const startedAt = Date.now();
  const slow = await viewer.request(url);
  assert.equal(slow.status, 504);
  assert.ok(Date.now() - startedAt < 3000, "respeita o tempo limite configurado");
  delete state.listDelayMs;

  assert.equal(await operationRows(), 0);
  assert.equal(countStep(routerService, "execute"), 0);
  assert.equal(
    countStep(routerService, "close"),
    countStep(routerService, "openTarget"),
    "todo alvo aberto é fechado",
  );
});

test("reconcileInterrupted for removals: confirms only proven absence and keeps doubt as inconclusive", async (t) => {
  const { db, company, router, operator, routerService } = await setupRemovalFixture(t);
  const reconcile = () =>
    createRouterOperations({
      db,
      routerService,
      operationTimeoutMs: 2000,
    }).reconcileInterrupted();
  const seedRunning = async (type, parameters, key, { dispatched = true } = {}) => {
    const {
      rows: [row],
    } = await db.query(
      `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at,previous_state)
       VALUES($1,$2,$3,1,$4,$5::jsonb,$6,'running',${dispatched ? "now()" : "NULL"},$7::jsonb) RETURNING id`,
      [
        company.id,
        router.id,
        operator.user.id,
        type,
        JSON.stringify(parameters),
        key,
        JSON.stringify({ kind: type === "dmz_remove" ? "dmz" : "port_forward", wan: "wan1" }),
      ],
    );
    return row.id;
  };
  const rowOf = async (id) =>
    (await db.query("SELECT status, result FROM router_operations WHERE id=$1", [id])).rows[0];
  const resolve = (id) =>
    db.query(
      "UPDATE router_operations SET resolved_at=now(), resolved_by=$1, resolution_reason='ok' WHERE id=$2 AND status='inconclusive'",
      [operator.user.id, id],
    );
  const verifyCalls = [];
  const useVerify = (fn) =>
    routerService.setOpenTarget(async () => ({
      async execute() {
        throw new Error("reconcileInterrupted nunca reenvia execute");
      },
      async verify(req) {
        verifyCalls.push(req);
        return fn(req);
      },
      async close() {},
    }));

  // 1) Ausência comprovada por leitura positiva => confirmed.
  useVerify(() => ({ verified: true }));
  const absentPf = await seedRunning("port_forward_remove", PF_PARAMS, "rec-pf");
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 1, failed: 0, inconclusive: 0 });
  const confirmedRow = await rowOf(absentPf);
  assert.equal(confirmedRow.status, "confirmed");
  assert.equal(confirmedRow.result.reconciled, true);
  assert.equal(verifyCalls.at(-1).reconcile, true);
  assert.equal(verifyCalls.at(-1).type, "port_forward_remove");
  assert.deepEqual(verifyCalls.at(-1).parameters, PF_PARAMS);

  // 2) DMZ idem.
  const absentDmz = await seedRunning("dmz_remove", DMZ_PARAMS, "rec-dmz");
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 1, failed: 0, inconclusive: 0 });
  assert.equal((await rowOf(absentDmz)).status, "confirmed");

  // 3) Regra ainda presente (ou DMZ sem a exceção removida) => inconclusive.
  useVerify(() => ({ verified: false }));
  const stillThere = await seedRunning("port_forward_remove", PF_PARAMS, "rec-presente");
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 0, failed: 0, inconclusive: 1 });
  assert.equal((await rowOf(stillThere)).status, "inconclusive");
  await resolve(stillThere);

  // 4) Erro de leitura (inclusive com texto sensível) => inconclusive e nunca confirmado.
  useVerify(() => {
    throw new Error("password=segredo-bruto");
  });
  const unreadable = await seedRunning("dmz_remove", DMZ_PARAMS, "rec-erro");
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 0, failed: 0, inconclusive: 1 });
  const unreadableRow = await rowOf(unreadable);
  assert.equal(unreadableRow.status, "inconclusive");
  assert.equal(JSON.stringify(unreadableRow.result).includes("segredo-bruto"), false);
  await resolve(unreadable);

  // 5) Sem marco durável de envio nada foi enviado: nem se tenta ler, a operação falha sem
  // bloquear o equipamento (em vez de ficar inconclusiva à espera de resolução de administrador).
  const verifiesBefore = verifyCalls.length;
  useVerify(() => ({ verified: true }));
  const neverSent = await seedRunning("port_forward_remove", PF_PARAMS, "rec-sem-envio", {
    dispatched: false,
  });
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 0, failed: 1, inconclusive: 0 });
  const neverSentRow = await rowOf(neverSent);
  assert.equal(neverSentRow.status, "failed");
  assert.equal(neverSentRow.result.code, "interrupted_before_send");
  assert.equal(verifyCalls.length, verifiesBefore);

  // 6) Configuração do equipamento mudou depois da operação: não confirma por leitura.
  await db.query(
    "UPDATE routers SET config_version=2, connection_tested_version=2 WHERE id=$1",
    [router.id],
  );
  const changedConfig = await seedRunning("dmz_remove", DMZ_PARAMS, "rec-config");
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 0, failed: 0, inconclusive: 1 });
  assert.equal((await rowOf(changedConfig)).status, "inconclusive");
  assert.equal(verifyCalls.length, verifiesBefore);
});

test("reconcileInterrupted: órfã sem dispatched_at falha como interrupted_before_send, não bloqueia o roteador e nem abre o equipamento; com dispatched_at segue as regras antigas", async (t) => {
  const { db, company, router, operator, routerService } = await setupRemovalFixture(t);
  const url = opsPath(company.id, router.id);
  const reconcile = () =>
    createRouterOperations({ db, routerService, operationTimeoutMs: 2000 }).reconcileInterrupted();
  const seedRunning = async (type, parameters, key, { dispatched }) => {
    const {
      rows: [row],
    } = await db.query(
      `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at)
       VALUES($1,$2,$3,1,$4,$5::jsonb,$6,'running',${dispatched ? "now()" : "NULL"}) RETURNING id`,
      [company.id, router.id, operator.user.id, type, JSON.stringify(parameters), key],
    );
    return row.id;
  };
  const rowOf = async (id) =>
    (
      await db.query(
        "SELECT status, result, finished_at, resolved_at, dispatched_at FROM router_operations WHERE id=$1",
        [id],
      )
    ).rows[0];

  // Qualquer leitura do equipamento seria um erro: sem dispatched_at não há o que conferir.
  let opened = 0;
  routerService.setOpenTarget(async () => {
    opened += 1;
    throw new Error("a reconciliação não deve abrir o equipamento");
  });

  const cases = [
    ["conntrack_clear", {}],
    ["port_forward", { protocol: "tcp", externalPort: 9000, internalIp: "192.168.112.15", internalPort: 9000 }],
    ["dmz", { internalIp: "192.168.112.55" }],
    ["port_forward_remove", PF_PARAMS],
    ["dmz_remove", DMZ_PARAMS],
  ];
  for (const [type, parameters] of cases) {
    const id = await seedRunning(type, parameters, `antes-${type}`, { dispatched: false });
    assert.deepEqual(
      await reconcile(),
      { checked: 1, confirmed: 0, failed: 1, inconclusive: 0 },
      type,
    );
    const row = await rowOf(id);
    assert.equal(row.status, "failed", type);
    assert.deepEqual(
      row.result,
      {
        ok: false,
        code: "interrupted_before_send",
        message: "O servidor parou antes de enviar a alteração; nada foi aplicado no equipamento.",
        reconciled: true,
      },
      type,
    );
    assert.ok(row.finished_at, type);
    assert.equal(row.resolved_at, null, type);
    assert.equal(row.dispatched_at, null, type);
    // A linha seguinte do mesmo roteador só entra no loop porque a anterior não bloqueia.
  }
  assert.equal(opened, 0);

  // O roteador continua livre: uma operação normal passa (não há 409 por pendência).
  routerService.setOpenTarget(null);
  const next = await operator.request(url, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "depois-da-orfa",
  });
  assert.equal(next.status, 201);
  assert.equal(next.data.status, "confirmed");

  // O histórico expõe o código e a mensagem para a tela.
  const history = await operator.request(`${url}?limit=20`);
  const interrupted = history.data.items.filter((item) => item.result?.code === "interrupted_before_send");
  assert.equal(interrupted.length, cases.length);
  assert.ok(interrupted.every((item) => item.status === "failed" && item.resolution === null));

  // Com dispatched_at nada muda: conntrack_clear é sempre inconclusiva (e bloqueia até resolver)...
  const clearSent = await seedRunning("conntrack_clear", {}, "depois-conntrack", { dispatched: true });
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 0, failed: 0, inconclusive: 1 });
  const clearRow = await rowOf(clearSent);
  assert.equal(clearRow.status, "inconclusive");
  assert.equal(clearRow.result.code, "interrupted");
  const blocked = await operator.request(url, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "bloqueada",
  });
  assert.equal(blocked.status, 409);
  await db.query(
    "UPDATE router_operations SET resolved_at=now(), resolved_by=$1, resolution_reason='conferido' WHERE id=$2",
    [operator.user.id, clearSent],
  );

  // ...e a remoção com dispatched_at ainda pode confirmar por leitura positiva.
  routerService.setOpenTarget(async () => ({
    async execute() {
      throw new Error("reconcileInterrupted nunca reenvia execute");
    },
    async verify() {
      return { verified: true };
    },
    async close() {},
  }));
  const removalSent = await seedRunning("port_forward_remove", PF_PARAMS, "depois-remocao", {
    dispatched: true,
  });
  assert.deepEqual(await reconcile(), { checked: 1, confirmed: 1, failed: 0, inconclusive: 0 });
  assert.equal((await rowOf(removalSent)).status, "confirmed");
});

const LIVE_LIMITS_SQL = `SELECT pg_backend_pid() AS pid,
  current_setting('idle_session_timeout') AS idle,
  current_setting('idle_in_transaction_session_timeout') AS "idleInTx",
  current_setting('statement_timeout') AS statement`;

test("sessão dona do lock: limites do PostgreSQL durante a operação e conexão devolvida ao pool sem eles", async (t) => {
  const { db, company, router, operator, routerService } = await setupRemovalFixture(t, {
    liveSessionTimeoutMs: 90000,
  });
  const { rows: [defaults] } = await db.query(LIVE_LIMITS_SQL);
  let during = null;
  const originalOpen = routerService.openTarget.bind(routerService);
  routerService.openTarget = async (row, context) => {
    // `tx` é a sessão que segura o lock LIVE durante a conversa com o equipamento.
    during = (await context.tx.query(LIVE_LIMITS_SQL)).rows[0];
    return originalOpen(row, context);
  };

  const res = await operator.request(opsPath(company.id, router.id), {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "limites-da-sessao",
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.status, "confirmed");
  assert.deepEqual(
    { idle: during.idle, idleInTx: during.idleInTx, statement: during.statement },
    { idle: "90s", idleInTx: "90s", statement: "90s" },
  );

  // A mesma conexão volta ao pool com os valores padrão (pega todas as conexões do pool
  // ao mesmo tempo para achar a que serviu a operação).
  const clients = await Promise.all(Array.from({ length: 4 }, () => db.pool.connect()));
  try {
    const seen = await Promise.all(clients.map(async (client) => (await client.query(LIVE_LIMITS_SQL)).rows[0]));
    const reused = seen.find((row) => row.pid === during.pid);
    assert.ok(reused, "a conexão da operação voltou ao pool");
    assert.deepEqual(
      { idle: reused.idle, idleInTx: reused.idleInTx, statement: reused.statement },
      { idle: defaults.idle, idleInTx: defaults.idleInTx, statement: defaults.statement },
    );
  } finally {
    for (const client of clients) client.release();
  }
});

test("sessão zumbi: o PostgreSQL encerra a sessão parada, o lock cai e a reconciliação com o painel no ar libera o roteador sem reinício", async (t) => {
  const { db, company, router, operator, routerService, operations } = await setupRemovalFixture(t, {
    liveSessionTimeoutMs: 1000,
  });
  const url = opsPath(company.id, router.id);
  const originalOpen = routerService.openTarget.bind(routerService);
  let entered;
  const enteredOpen = new Promise((resolve) => {
    entered = resolve;
  });
  let unblock;
  const stuck = new Promise((_resolve, reject) => {
    unblock = () => reject(new Error("liberado pelo teste"));
  });
  // Processo "travado": a conversa com o equipamento nunca termina e ignora o sinal de
  // tempo limite, com a sessão do lock aberta e parada.
  routerService.openTarget = async () => {
    entered();
    return stuck;
  };

  const pending = operator.request(url, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "travada",
  });
  // Sem liberar o processo travado, a conexão nunca volta ao pool e o encerramento do
  // teste ficaria preso: libera sempre, inclusive quando uma asserção falha.
  let pendingSettled = false;
  try {
    await enteredOpen;
    const { rows: [running] } = await db.query(
      "SELECT id, status, dispatched_at FROM router_operations WHERE idempotency_key='travada'",
    );
    assert.equal(running.status, "running");
    assert.equal(running.dispatched_at, null);

    // Enquanto a sessão está viva, a reconciliação não toca na operação.
    assert.deepEqual(await operations.reconcileInterrupted(), {
      checked: 0,
      confirmed: 0,
      failed: 0,
      inconclusive: 0,
    });
    const blocked = await operator.request(url, {
      type: "conntrack_clear",
      parameters: {},
      idempotencyKey: "bloqueada-pela-travada",
    });
    assert.equal(blocked.status, 409);

    // Depois do limite de ociosidade o PostgreSQL encerra a sessão e o lock cai; a próxima
    // rodada periódica resolve a operação sem reiniciar o painel.
    let summary;
    const deadline = Date.now() + 10000;
    do {
      await new Promise((resolve) => setTimeout(resolve, 250));
      summary = await operations.reconcileInterrupted();
    } while (summary.checked === 0 && Date.now() < deadline);
    assert.deepEqual(summary, { checked: 1, confirmed: 0, failed: 1, inconclusive: 0 });
    const { rows: [row] } = await db.query(
      "SELECT status, result FROM router_operations WHERE id=$1",
      [running.id],
    );
    assert.equal(row.status, "failed");
    assert.equal(row.result.code, "interrupted_before_send");

    // O processo travado acorda depois: a sessão já morreu, ele não sobrescreve o resultado.
    unblock();
    const late = await pending;
    pendingSettled = true;
    assert.equal(late.status, 500);
    assert.equal(
      (await db.query("SELECT status FROM router_operations WHERE id=$1", [running.id])).rows[0].status,
      "failed",
    );

    // O roteador está livre.
    routerService.openTarget = originalOpen;
    const next = await operator.request(url, {
      type: "conntrack_clear",
      parameters: {},
      idempotencyKey: "depois-da-zumbi",
    });
    assert.equal(next.status, 201);
    assert.equal(next.data.status, "confirmed");
  } finally {
    if (!pendingSettled) {
      unblock();
      await pending.catch(() => {});
    }
  }
});

test("reconciliação periódica: rodadas sobrepostas compartilham a mesma execução e nada começa depois de close()", async (t) => {
  const { db, company, router, operator, routerService } = await setupRemovalFixture(t);
  const operations = createRouterOperations({ db, routerService, operationTimeoutMs: 2000 });
  const seed = async (key) =>
    (
      await db.query(
        `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status)
         VALUES($1,$2,$3,1,'port_forward','{"protocol":"tcp","externalPort":9100,"internalIp":"192.168.112.15","internalPort":9100}'::jsonb,$4,'running')
         RETURNING id`,
        [company.id, router.id, operator.user.id, key],
      )
    ).rows[0].id;

  const first = await seed("orfa-sobreposta");
  const a = operations.reconcileInterrupted();
  const b = operations.reconcileInterrupted();
  assert.equal(a, b);
  assert.deepEqual(await a, { checked: 1, confirmed: 0, failed: 1, inconclusive: 0 });
  assert.equal(
    (await db.query("SELECT status FROM router_operations WHERE id=$1", [first])).rows[0].status,
    "failed",
  );

  const second = await seed("orfa-depois-do-close");
  await operations.close();
  assert.deepEqual(await operations.reconcileInterrupted(), {
    checked: 0,
    confirmed: 0,
    failed: 0,
    inconclusive: 0,
  });
  assert.equal(
    (await db.query("SELECT status FROM router_operations WHERE id=$1", [second])).rows[0].status,
    "running",
  );
});
