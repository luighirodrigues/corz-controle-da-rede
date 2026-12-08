import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { generate } from "otplib";
import { createTestDatabase, testDatabaseUrl } from "./postgres-fixture.mjs";
import { createApp } from "../server/app.mjs";
import { openDatabase } from "../server/db.mjs";
import { startServer } from "../server/index.mjs";
import { createRouterService } from "../server/routers/routes.mjs";
import {
  createHuaweiAr280Adapter,
  HUAWEI_AR280_SUPPORTED_FIRMWARE,
} from "../server/routers/adapters/huawei-ar280.mjs";

const ORIGIN = "http://localhost:3080";
const PASSWORD = "final-integration-password-9911";
const HOST_KEY = Buffer.from("final-integration-host-key");
const FINGERPRINT = `SHA256:${createHash("sha256").update(HOST_KEY).digest("base64").replace(/=+$/, "")}`;

function createClient(port) {
  let cookie = "";
  let csrf = "";
  return async (path, body, method = body !== undefined ? "POST" : "GET") => {
    const res = await fetch(`http://127.0.0.1:${port}/api${path}`, {
      method,
      headers: {
        origin: ORIGIN,
        cookie,
        "content-type": "application/json",
        "x-csrf-token": csrf,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    const data = await res.json();
    if (data.csrfToken) csrf = data.csrfToken;
    return { status: res.status, data };
  };
}

function createStatefulHuaweiAdapter() {
  const stateByHost = new Map();
  let customOpenBehavior = null;
  const calls = [];

  const getState = (host) => {
    if (!stateByHost.has(host)) {
      stateByHost.set(host, {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["GigabitEthernet0/0/1"],
        portForwards: [],
        dmz: { enabled: false, internalIp: null, wan: null },
        conntrackEntries: 7,
      });
    }
    return stateByHost.get(host);
  };

  const adapter = {
    brand: "huawei",
    model: "AR280",
    transport: "ssh",
    calls,
    getState,
    setCustomOpen(fn) {
      customOpenBehavior = fn;
    },
    supportedActions(row) {
      const lans = row.lanNetworks ?? row.lan_networks ?? [];
      const wans = row.wanTargets ?? row.wan_targets ?? [];
      if (Array.isArray(lans) && lans.length > 0 && Array.isArray(wans) && wans.length > 0) {
        return ["conntrack_clear", "port_forward", "dmz"];
      }
      return ["conntrack_clear"];
    },
    async testConnection({ target }) {
      const st = getState(target.host);
      return {
        status: "valid",
        firmware: HUAWEI_AR280_SUPPORTED_FIRMWARE,
        identity: `AR280-${target.host}`,
        observedState: {
          lanNetworks: [...st.lanNetworks],
          wanTargets: [...st.wanTargets],
        },
      };
    },
    async open({ target, signal }) {
      if (customOpenBehavior) {
        return customOpenBehavior({ target, signal, state: getState(target.host) });
      }
      const st = getState(target.host);
      return {
        async readState(req, opts) {
          if (opts?.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "readState", host: target.host, type: req.type });
          return structuredClone(st);
        },
        async execute(req, opts) {
          if (opts?.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "execute", host: target.host, type: req.type });
          if (req.type === "conntrack_clear") {
            const clearedCount = st.conntrackEntries;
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
          throw new Error(`Unsupported action ${req.type}`);
        },
        async verify(req, opts) {
          if (opts?.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "verify", host: target.host, type: req.type });
          if (req.type === "conntrack_clear") {
            return { verified: true };
          }
          if (req.type === "port_forward") {
            const found = st.portForwards.some(
              (r) =>
                r.protocol === req.parameters.protocol &&
                r.externalPort === req.parameters.externalPort &&
                r.internalIp === req.parameters.internalIp &&
                r.internalPort === req.parameters.internalPort &&
                r.wan === req.wan,
            );
            return { verified: found };
          }
          if (req.type === "dmz") {
            return {
              verified:
                st.dmz.enabled === true &&
                st.dmz.internalIp === req.parameters.internalIp &&
                st.dmz.wan === req.wan,
            };
          }
          return { verified: false };
        },
        async close() {},
      };
    },
  };

  return adapter;
}

test("full integration: two companies, three Huawei actions, scope-before-reauth, PATCH guard, scoped resolve, pool concurrency, and credential hiding", async (t) => {
  const database = await createTestDatabase(t);
  const db = openDatabase(database);
  const config = {
    nodeEnv: "test",
    appOrigin: ORIGIN,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "final-setup-token-long-enough",
    retentionDays: 90,
    routerCredentialKey: randomBytes(32).toString("base64"),
    routerManagementCidrs: ["192.168.112.0/24"],
    routerConnectTimeoutMs: 1000,
    routerHttpsTrustProfiles: {},
    routerCompanyRoutes: {},
  };

  const huaweiAdapter = createStatefulHuaweiAdapter();
  const app = createApp({
    config,
    db,
    resolver: { status: async () => ({ version: "test", protection_enabled: true }) },
    sync: { status: () => ({}), run: async () => {} },
    blocks: { list: async () => ({ items: [] }) },
    routerAdapters: {
      "huawei:AR280:ssh": huaweiAdapter,
    },
  });

  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  // Bootstrap admin + MFA
  const admin = createClient(port);
  assert.equal(
    (
      await admin("/setup", {
        name: "Admin Final",
        username: "admin.final",
        password: PASSWORD,
        token: config.setupToken,
      })
    ).status,
    200,
  );
  const mfaInit = await admin("/auth/mfa/enable", { password: PASSWORD });
  assert.equal(mfaInit.status, 200);
  const mfaDone = await admin("/auth/mfa/confirm", {
    challengeToken: mfaInit.data.challengeToken,
    code: await generate({
      secret: mfaInit.data.secret,
      epoch: Math.floor(Date.now() / 1000) - 30,
    }),
  });
  assert.equal(mfaDone.status, 200);

  // Two companies + invites + activation
  const compA = (await admin("/companies", { name: "Empresa Alfa" })).data;
  const compB = (await admin("/companies", { name: "Empresa Beta" })).data;

  const opAInv = await admin("/users", {
    name: "Op Alfa",
    username: "op.alfa",
    role: "company_member",
    companyId: compA.id,
    companyRole: "operator",
  });
  const viewAInv = await admin("/users", {
    name: "Viewer Alfa",
    username: "view.alfa",
    role: "company_member",
    companyId: compA.id,
    companyRole: "viewer",
  });
  const opBInv = await admin("/users", {
    name: "Op Beta",
    username: "op.beta",
    role: "company_member",
    companyId: compB.id,
    companyRole: "operator",
  });
  const globalViewerInv = await admin("/users", {
    name: "Global Viewer",
    username: "view.global",
    role: "viewer",
  });

  const opA = createClient(port);
  const viewA = createClient(port);
  const opB = createClient(port);
  const globalViewer = createClient(port);
  assert.equal((await opA("/auth/activate", { token: opAInv.data.token, password: PASSWORD })).status, 200);
  assert.equal((await viewA("/auth/activate", { token: viewAInv.data.token, password: PASSWORD })).status, 200);
  assert.equal((await opB("/auth/activate", { token: opBInv.data.token, password: PASSWORD })).status, 200);
  assert.equal((await globalViewer("/auth/activate", { token: globalViewerInv.data.token, password: PASSWORD })).status, 200);

  const secretA = "router-secret-alfa-999";
  const secretB = "router-secret-beta-999";
  const routerA = (
    await admin(`/companies/${compA.id}/routers`, {
      name: "AR280 Alfa",
      brand: "huawei",
      model: "AR280",
      managementHost: "192.168.112.10",
      managementPort: 22,
      transport: "ssh",
      username: "corz_ro",
      password: secretA,
      sshHostFingerprint: FINGERPRINT,
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["GigabitEthernet0/0/1"],
    })
  ).data;
  const routerB = (
    await admin(`/companies/${compB.id}/routers`, {
      name: "AR280 Beta",
      brand: "huawei",
      model: "AR280",
      managementHost: "192.168.112.11",
      managementPort: 22,
      transport: "ssh",
      username: "corz_ro",
      password: secretB,
      sshHostFingerprint: FINGERPRINT,
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["GigabitEthernet0/0/1"],
    })
  ).data;

  // Test connections on both companies
  assert.equal((await opA(`/companies/${compA.id}/routers/${routerA.id}/connection-test`, {})).data.connectionStatus, "valid");
  assert.equal((await opB(`/companies/${compB.id}/routers/${routerB.id}/connection-test`, {})).data.connectionStatus, "valid");

  // Scope-before-reauth & scope-before-role checks with stale strong_at
  await db.query("UPDATE sessions SET strong_at = $1", [Date.now() - 10 * 60000]);

  // Crossed company/router -> 404 BEFORE 403 reauth
  assert.equal(
    (
      await opA(`/companies/${compB.id}/routers/${routerB.id}/operations`, {
        type: "conntrack_clear",
        parameters: {},
        idempotencyKey: "cross-1",
      })
    ).status,
    404,
  );
  assert.equal(
    (
      await opA(`/companies/${compA.id}/routers/${routerB.id}/operations`, {
        type: "conntrack_clear",
        parameters: {},
        idempotencyKey: "cross-2",
      })
    ).status,
    404,
  );
  assert.equal(
    (await admin(`/companies/${compA.id}/routers/${routerB.id}`, { name: "X" }, "PATCH")).status,
    404,
  );
  // Non-admin member on PUT members: 404 out-of-scope, 403 in-scope (never reveals user existence)
  assert.equal(
    (await opA(`/companies/${compB.id}/members/99999`, { role: "viewer" }, "PUT")).status,
    404,
  );
  assert.equal(
    (await opA(`/companies/${compA.id}/members/99999`, { role: "viewer" }, "PUT")).status,
    403,
  );
  // Reader on valid scope gets 403 (role), not reauth prompt
  const viewerAttempt = await viewA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "viewer-1",
  });
  assert.equal(viewerAttempt.status, 403);
  assert.doesNotMatch(viewerAttempt.data.error, /reautent/i);

  // Operator in valid scope gets 403 reauth, then reauthenticates
  const opStale = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "alfa-clear-1",
  });
  assert.equal(opStale.status, 403);
  assert.match(opStale.data.error, /reautent/i);

  assert.equal((await opA("/auth/reauth", { password: PASSWORD })).status, 200);
  assert.equal((await opB("/auth/reauth", { password: PASSWORD })).status, 200);
  assert.equal(
    (
      await admin("/auth/reauth", {
        password: PASSWORD,
        code: await generate({ secret: mfaInit.data.secret }),
      })
    ).status,
    200,
  );

  // 3 actions on Empresa Alfa + idempotency + clearedCount preservation
  const opClear = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "alfa-clear-1",
  });
  assert.equal(opClear.status, 201);
  assert.equal(opClear.data.status, "confirmed");
  assert.equal(opClear.data.result.clearedCount, 7);

  const opClearDup = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "alfa-clear-1",
  });
  assert.equal(opClearDup.status, 200);
  assert.equal(opClearDup.data.id, opClear.data.id);

  const opClearMismatch = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "dmz",
    parameters: { internalIp: "192.168.112.50" },
    idempotencyKey: "alfa-clear-1",
  });
  assert.equal(opClearMismatch.status, 409);

  const opPf = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "port_forward",
    parameters: {
      protocol: "tcp",
      externalPort: 8443,
      internalIp: "192.168.112.20",
      internalPort: 443,
    },
    idempotencyKey: "alfa-pf-1",
  });
  assert.equal(opPf.status, 201);
  assert.equal(opPf.data.status, "confirmed");

  const opDmz = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "dmz",
    parameters: { internalIp: "192.168.112.50" },
    idempotencyKey: "alfa-dmz-1",
  });
  assert.equal(opDmz.status, 201);
  assert.equal(opDmz.data.status, "confirmed");

  // Empresa Beta runs its own operation independently
  const opBetaRes = await opB(`/companies/${compB.id}/routers/${routerB.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "beta-clear-1",
  });
  assert.equal(opBetaRes.status, 201);
  assert.equal(opBetaRes.data.status, "confirmed");

  // Reader sees history in Alfa (200), 404 on Beta, and globalViewer keeps DNS while blocked on ops
  const viewHist = await viewA(`/companies/${compA.id}/routers/${routerA.id}/operations`);
  assert.equal(viewHist.status, 200);
  assert.equal(viewHist.data.total, 3);
  assert.equal((await viewA(`/companies/${compB.id}/routers/${routerB.id}/operations`)).status, 404);
  assert.equal((await globalViewer("/status")).status, 200);
  assert.equal((await globalViewer(`/companies/${compA.id}/routers/${routerA.id}/operations`)).status, 403);

  // Credential hiding across API responses, router_operations, and security_audit
  const serializedAll = JSON.stringify([viewHist.data, routerA, routerB]);
  assert.equal(serializedAll.includes(secretA), false);
  assert.equal(serializedAll.includes(secretB), false);
  assert.equal(serializedAll.includes(FINGERPRINT), false);
  const auditRows = await db.query("SELECT action, result FROM security_audit");
  assert.equal(JSON.stringify(auditRows.rows).includes(secretA), false);

  // In-flight operation exercises real HTTP PATCH guard (beforeRouterUpdate -> 409) & connection-test guard (409)
  let signalInFlight;
  let releaseInFlight;
  const inFlightEntered = new Promise((r) => {
    signalInFlight = r;
  });
  const inFlightHold = new Promise((r) => {
    releaseInFlight = r;
  });

  huaweiAdapter.setCustomOpen(async ({ target, state }) => ({
    async readState() {
      return structuredClone(state);
    },
    async execute() {
      if (target.host === "192.168.112.10") {
        signalInFlight();
        await inFlightHold;
      }
      return { clearedCount: 1 };
    },
    async verify() {
      return { verified: true };
    },
    async close() {},
  }));

  const inFlightReq = opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "alfa-inflight-1",
  });
  await inFlightEntered;

  const patchDuringOp = await admin(
    `/companies/${compA.id}/routers/${routerA.id}`,
    { name: "Blocked Rename" },
    "PATCH",
  );
  assert.equal(patchDuringOp.status, 409);

  const testDuringOp = await opA(
    `/companies/${compA.id}/routers/${routerA.id}/connection-test`,
    {},
  );
  assert.equal(testDuringOp.status, 409);

  // Pool concurrency test: run concurrent operation on routerB while routerA is held open (plus 3 more routers -> exceeds pool max=4 if Phase 2 held a connection across I/O!)
  const extraRouters = [];
  for (let i = 0; i < 4; i++) {
    const r = (
      await admin(`/companies/${compB.id}/routers`, {
        name: `AR280 Pool ${i}`,
        brand: "huawei",
        model: "AR280",
        managementHost: `192.168.112.${50 + i}`,
        managementPort: 22,
        transport: "ssh",
        username: "corz_ro",
        password: secretB,
        sshHostFingerprint: FINGERPRINT,
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["GigabitEthernet0/0/1"],
      })
    ).data;
    assert.equal(
      (await opB(`/companies/${compB.id}/routers/${r.id}/connection-test`, {})).data.connectionStatus,
      "valid",
    );
    extraRouters.push(r);
  }
  const poolBurst = await Promise.all(
    extraRouters.map((r, i) =>
      opB(`/companies/${compB.id}/routers/${r.id}/operations`, {
        type: "conntrack_clear",
        parameters: {},
        idempotencyKey: `pool-burst-${i}`,
      }),
    ),
  );
  for (const res of poolBurst) {
    assert.equal(res.status, 201);
    assert.equal(res.data.status, "confirmed");
  }

  releaseInFlight();
  const finishedInFlight = await inFlightReq;
  assert.equal(finishedInFlight.status, 201);
  assert.equal(finishedInFlight.data.status, "confirmed");

  // Post-send timeout forwarded via { signal } -> inconclusive, then resolved via frontend scoped route!
  huaweiAdapter.setCustomOpen(async () => ({
    async readState() {
      return {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["GigabitEthernet0/0/1"],
        portForwards: [],
        dmz: { enabled: false, internalIp: null, wan: null },
      };
    },
    async execute(_req, { signal }) {
      assert.ok(signal instanceof AbortSignal);
      throw Object.assign(new Error("Timed out post send"), { code: "ETIMEDOUT" });
    },
    async verify() {
      return { verified: false };
    },
    async close() {},
  }));

  const incRes = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`, {
    type: "conntrack_clear",
    parameters: {},
    idempotencyKey: "alfa-inc-1",
  });
  assert.equal(incRes.status, 201);
  assert.equal(incRes.data.status, "inconclusive");

  // Wrong router/company on scoped resolve -> 404 even before resolution
  assert.equal(
    (
      await admin(
        `/companies/${compB.id}/routers/${routerB.id}/operations/${incRes.data.id}/resolve`,
        { reason: "Escopo errado" },
      )
    ).status,
    404,
  );
  // Operator cannot resolve -> 403
  assert.equal(
    (
      await opA(
        `/companies/${compA.id}/routers/${routerA.id}/operations/${incRes.data.id}/resolve`,
        { reason: "Operador tentando resolver" },
      )
    ).status,
    403,
  );
  // Admin resolves via scoped route -> 200
  const scopedResolved = await admin(
    `/companies/${compA.id}/routers/${routerA.id}/operations/${incRes.data.id}/resolve`,
    { reason: "Verificado no equipamento" },
  );
  assert.equal(scopedResolved.status, 200);
  assert.equal(scopedResolved.data.status, "inconclusive");
  assert.equal(scopedResolved.data.resolution.reason, "Verificado no equipamento");

  // Disabled user in flight (even before session row is cleaned up) loses company/router access immediately
  await db.query("UPDATE users SET status='disabled' WHERE id=$1", [
    opAInv.data.user.id,
  ]);
  const afterDbDisable = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`);
  assert.equal(afterDbDisable.status, 401);

  // Re-enable in DB then test PATCH /users/:id with full payload
  await db.query("UPDATE users SET status='active' WHERE id=$1", [opAInv.data.user.id]);
  const disabledRes = await admin(
    `/users/${opAInv.data.user.id}`,
    { name: "Op Alfa", username: "op.alfa", role: "company_member", status: "disabled" },
    "PATCH",
  );
  assert.equal(disabledRes.status, 200);
  const afterDisable = await opA(`/companies/${compA.id}/routers/${routerA.id}/operations`);
  assert.equal(afterDisable.status, 401);
});

test("reactivation revalidates managementHost CIDR, SSH read error is typed Error, and startServer runs reconcileInterrupted", async (t) => {
  const database = await createTestDatabase(t);
  const db = openDatabase(database);
  const config = {
    nodeEnv: "test",
    appOrigin: ORIGIN,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "reactivate-setup-token-long",
    retentionDays: 90,
    routerCredentialKey: randomBytes(32).toString("base64"),
    routerManagementCidrs: ["192.168.112.0/24"],
    routerConnectTimeoutMs: 500,
    routerHttpsTrustProfiles: {},
    routerCompanyRoutes: {},
  };

  await db.query("INSERT INTO companies(id, name, active) VALUES(1, 'Alfa', true)");
  const serviceBroad = createRouterService({ db, config });
  const created = await serviceBroad.createRouter({
    companyId: 1,
    input: {
      name: "AR280 Reactivate",
      brand: "huawei",
      model: "AR280",
      managementHost: "192.168.112.20",
      managementPort: 22,
      transport: "ssh",
      username: "ops",
      password: "secret-password",
      sshHostFingerprint: FINGERPRINT,
      active: false,
    },
  });
  assert.equal(created.active, false);

  // Narrow management CIDRs; reactivating without sending managementHost must reject (400)
  const narrowedService = createRouterService({
    db,
    config: { ...config, routerManagementCidrs: ["10.20.0.0/16"] },
  });
  await assert.rejects(
    narrowedService.updateRouter({
      companyId: 1,
      routerId: created.id,
      input: { active: true },
    }),
    (err) => err.status === 400 && /permitidas/i.test(err.message),
  );

  // Typed SSH error from Huawei readState() when exec fails
  let execCount = 0;
  const sshAdapter = createHuaweiAr280Adapter({
    sshClientFactory: () => {
      const handlers = new Map();
      const client = {
        on(ev, fn) {
          handlers.set(ev, fn);
          return client;
        },
        once(ev, fn) {
          handlers.set(ev, fn);
          return client;
        },
        connect(opts) {
          queueMicrotask(() => {
            opts.hostVerifier?.(HOST_KEY, () => {});
            handlers.get("ready")?.();
          });
        },
        exec(_cmd, cb) {
          execCount++;
          if (execCount === 1) {
            const sHandlers = new Map();
            const stream = {
              on(ev, fn) {
                sHandlers.set(ev, fn);
                return stream;
              },
              stderr: { on() {} },
            };
            cb(null, stream);
            queueMicrotask(() => {
              sHandlers.get("data")?.(
                Buffer.from(
                  JSON.stringify({
                    model: "AR280",
                    version: HUAWEI_AR280_SUPPORTED_FIRMWARE,
                    sysname: "AR280-SSH",
                  }),
                ),
              );
              sHandlers.get("close")?.(0);
            });
            return;
          }
          cb(new Error("channel open failed"));
        },
        end() {},
        destroy() {},
      };
      return client;
    },
  });

  const handle = await sshAdapter.open({
    target: { host: "192.168.112.20", port: 22, model: "AR280" },
    credentials: { username: "ops", password: "secret" },
    trust: { sshHostFingerprint: FINGERPRINT },
    timeoutMs: 500,
  });
  await assert.rejects(
    () => handle.readState(),
    (err) => err instanceof Error && typeof err.message === "string" && err.message.length > 0,
  );
  await handle.close();

  // Seed user + orphaned running operation, then verify startServer runs reconcileInterrupted()
  const {
    rows: [user],
  } = await db.query(
    "INSERT INTO users(name,username,password_hash,role,created_at,status) VALUES('Boot','boot','hash','admin',now()::text,'active') RETURNING id",
  );
  const {
    rows: [orphan],
  } = await db.query(
    `INSERT INTO router_operations(company_id,router_id,user_id,config_version,type,parameters,idempotency_key,status,dispatched_at)
     VALUES(1,$1,$2,1,'conntrack_clear','{}'::jsonb,'boot-orphan','running',now()) RETURNING id`,
    [created.id, user.id],
  );

  const resolverStub = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify(
        req.url.startsWith("/control/status")
          ? { version: "test", protection_enabled: true }
          : req.url.startsWith("/control/querylog")
            ? { data: [], oldest: "" }
            : { user_rules: [] },
      ),
    );
  });
  resolverStub.listen(0, "127.0.0.1");
  await new Promise((r) => resolverStub.once("listening", r));
  t.after(() => new Promise((r) => resolverStub.close(r)));

  const running = await startServer({
    dev: false,
    logger: { info() {}, error() {} },
    config: {
      ...config,
      port: 0,
      host: "127.0.0.1",
      databaseUrl: testDatabaseUrl(),
      databaseOptions: `-c search_path=${database.schema}`,
      resolverUrl: `http://127.0.0.1:${resolverStub.address().port}`,
      resolverUsername: "u",
      resolverPassword: "p",
      syncIntervalSeconds: 30,
      requestTimeoutMs: 200,
    },
  });
  t.after(() => running.close());

  const {
    rows: [reconciled],
  } = await db.query("SELECT status, finished_at, result FROM router_operations WHERE id=$1", [
    orphan.id,
  ]);
  assert.equal(reconciled.status, "inconclusive");
  assert.ok(reconciled.finished_at);
  assert.equal(reconciled.result.reconciled, true);
});
