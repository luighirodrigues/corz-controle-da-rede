import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import pg from "pg";
import { createTestDatabase, testDatabaseUrl } from "./postgres-fixture.mjs";
import { openDatabase } from "../server/db.mjs";
import { postgresFromPool } from "../server/postgres.mjs";
import { createRouterOperations } from "../server/routers/operations.mjs";
import { createRouterService } from "../server/routers/service.mjs";
import { checkNatCompatibility } from "../server/routers/network.mjs";
import {
  createHuaweiAr280Adapter,
  HUAWEI_AR280_SUPPORTED_FIRMWARE,
} from "../server/routers/adapters/huawei-ar280.mjs";
import { createHash } from "node:crypto";

const { Pool } = pg;

const HOST_KEY = Buffer.from("liveness-test-host-key");
const FINGERPRINT = `SHA256:${createHash("sha256").update(HOST_KEY).digest("base64").replace(/=+$/, "")}`;

function makePoolDb(
  t,
  schema,
  { max = 4, connectionTimeoutMillis = 2000, applicationName = "corz-liveness-test" } = {},
) {
  const pool = new Pool({
    connectionString: testDatabaseUrl(),
    max,
    connectionTimeoutMillis,
    application_name: applicationName,
    options: `-c search_path=${schema}`,
  });
  const db = openDatabase(postgresFromPool(pool));
  t.after(() => db.close().catch(() => {}));
  return { db, pool };
}

function makeConfig() {
  return {
    nodeEnv: "test",
    appOrigin: "http://localhost:3080",
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "liveness-setup-token",
    retentionDays: 90,
    routerCredentialKey: randomBytes(32).toString("base64"),
    routerManagementCidrs: ["192.168.112.0/24"],
    routerConnectTimeoutMs: 1000,
    routerHttpsTrustProfiles: {},
    routerCompanyRoutes: {},
  };
}

async function seedFixture(db) {
  const {
    rows: [admin],
  } = await db.query(
    `INSERT INTO users(name, username, password_hash, role, created_at, status)
     VALUES('Admin', 'admin.live', 'hash', 'admin', now()::text, 'active')
     RETURNING id, role, status`,
  );
  const {
    rows: [operator],
  } = await db.query(
    `INSERT INTO users(name, username, password_hash, role, created_at, status)
     VALUES('Op', 'op.live', 'hash', 'company_member', now()::text, 'active')
     RETURNING id, role, status`,
  );
  const {
    rows: [company],
  } = await db.query(
    "INSERT INTO companies(name, active) VALUES('Empresa Live', true) RETURNING id",
  );
  await db.query(
    "INSERT INTO company_memberships(company_id, user_id, role) VALUES($1, $2, 'operator')",
    [company.id, operator.id],
  );

  const insertRouter = async (name, host, extra = {}) => {
    const {
      rows: [router],
    } = await db.query(
      `INSERT INTO routers(
        company_id, name, brand, model, management_host, management_port,
        transport, username, firmware, active, config_version,
        ssh_host_fingerprint, lan_networks, wan_targets,
        connection_status, connection_tested_at, connection_tested_version, available_actions
      ) VALUES(
        $1, $2, 'huawei', 'AR280', $3, 22,
        'ssh', 'corz_ro', $4, true, 1,
        $5, $6::jsonb, $7::jsonb,
        'valid', now(), 1, '["conntrack_clear","port_forward","dmz"]'::jsonb
      ) RETURNING *`,
      [
        company.id,
        name,
        host,
        HUAWEI_AR280_SUPPORTED_FIRMWARE,
        FINGERPRINT,
        JSON.stringify(extra.lanNetworks ?? ["192.168.112.0/24"]),
        JSON.stringify(extra.wanTargets ?? ["wan1"]),
      ],
    );
    return router;
  };

  return { admin, operator, company, insertRouter };
}

function makeStatefulService({ stateByRouter = new Map(), hooks = {} } = {}) {
  const calls = [];
  const getState = (routerId) => {
    if (!stateByRouter.has(routerId)) {
      stateByRouter.set(routerId, {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["wan1"],
        portForwards: [],
        dmz: { enabled: false, internalIp: null, wan: null },
        conntrackEntries: 5,
      });
    }
    return stateByRouter.get(routerId);
  };

  return {
    calls,
    getState,
    actionsFor(row) {
      return Array.isArray(row.available_actions) ? row.available_actions : [];
    },
    async openTarget(routerRow, opts = {}) {
      calls.push({ step: "openTarget", routerId: routerRow.id });
      if (hooks.onOpenTarget) {
        const custom = await hooks.onOpenTarget(routerRow, opts, getState(routerRow.id));
        if (custom) return custom;
      }
      const st = getState(routerRow.id);
      return {
        async readState(req, callOpts = {}) {
          if (callOpts.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "readState", routerId: routerRow.id, type: req.type });
          if (hooks.onReadState) {
            return hooks.onReadState(routerRow, req, callOpts, st);
          }
          return structuredClone(st);
        },
        async execute(req, callOpts = {}) {
          if (callOpts.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "execute", routerId: routerRow.id, type: req.type });
          if (hooks.onExecute) {
            return hooks.onExecute(routerRow, req, callOpts, st);
          }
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
          throw new Error(`Unsupported ${req.type}`);
        },
        async verify(req, callOpts = {}) {
          if (callOpts.signal?.aborted) {
            throw Object.assign(new Error("Aborted"), { name: "AbortError" });
          }
          calls.push({ step: "verify", routerId: routerRow.id, type: req.type });
          if (hooks.onVerify) {
            return hooks.onVerify(routerRow, req, callOpts, st);
          }
          if (req.type === "conntrack_clear") return { verified: true };
          if (req.type === "port_forward") {
            return {
              verified: st.portForwards.some(
                (r) =>
                  r.protocol === req.parameters.protocol &&
                  r.externalPort === req.parameters.externalPort &&
                  r.internalIp === req.parameters.internalIp &&
                  r.internalPort === req.parameters.internalPort &&
                  r.wan === req.wan,
              ),
            };
          }
          if (req.type === "dmz") {
            return {
              verified:
                st.dmz?.enabled === true &&
                st.dmz?.internalIp === req.parameters.internalIp &&
                st.dmz?.wan === req.wan,
            };
          }
          return { verified: false };
        },
        async close() {
          calls.push({ step: "close", routerId: routerRow.id });
        },
      };
    },
  };
}

test("two instances on same schema: startup reconcileInterrupted respects live op in reserve-dispatch gap and recovers orphans without replay", async (t) => {
  const baseDb = await createTestDatabase(t);
  const { db: dbA } = makePoolDb(t, baseDb.schema, {
    max: 3,
    applicationName: "corz-liveness-inst-a",
  });
  const { db: dbB } = makePoolDb(t, baseDb.schema, {
    max: 3,
    applicationName: "corz-liveness-inst-b",
  });

  const { operator, company, insertRouter } = await seedFixture(dbA);
  const routerLive = await insertRouter("R-Live", "192.168.112.10");
  const routerOrphanPf = await insertRouter("R-Orphan-PF", "192.168.112.11");
  const routerOrphanPreDispatch = await insertRouter("R-Orphan-Pre", "192.168.112.12");

  const sharedState = new Map();
  // Router B already has the port_forward applied on device before crash
  sharedState.set(routerOrphanPf.id, {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["wan1"],
    portForwards: [
      {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "wan1",
      },
    ],
    dmz: { enabled: false, internalIp: null, wan: null },
    conntrackEntries: 5,
  });
  // Router C also happens to have rule on device, but crashed BEFORE dispatched_at!
  sharedState.set(routerOrphanPreDispatch.id, {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["wan1"],
    portForwards: [
      {
        protocol: "tcp",
        externalPort: 9443,
        internalIp: "192.168.112.21",
        internalPort: 443,
        wan: "wan1",
      },
    ],
    dmz: { enabled: false, internalIp: null, wan: null },
    conntrackEntries: 5,
  });

  let signalInReserveDispatchGap;
  let releaseLiveOp;
  const enteredGap = new Promise((r) => {
    signalInReserveDispatchGap = r;
  });
  const holdGap = new Promise((r) => {
    releaseLiveOp = r;
  });

  const ioSnapshots = [];
  const captureIoDbState = async (stage) => {
    const { rows } = await dbB.query(
      `SELECT a.state, a.xact_start,
              EXISTS (
                SELECT 1 FROM pg_locks l
                WHERE l.pid = a.pid AND l.locktype = 'advisory' AND l.granted = true
              ) AS has_advisory_lock
       FROM pg_stat_activity a
       WHERE a.application_name = 'corz-liveness-inst-a'
         AND a.pid <> pg_backend_pid()`,
    );
    ioSnapshots.push({ stage, rows });
  };

  const serviceA = makeStatefulService({
    stateByRouter: sharedState,
    hooks: {
      async onOpenTarget(routerRow) {
        if (routerRow.id === routerLive.id) {
          await captureIoDbState("openTarget");
          signalInReserveDispatchGap();
          await holdGap;
        }
        return null;
      },
      async onReadState(routerRow, _req, _opts, st) {
        if (routerRow.id === routerLive.id) {
          await captureIoDbState("readState");
        }
        return structuredClone(st);
      },
      async onExecute(routerRow, req, _opts, st) {
        if (routerRow.id === routerLive.id) {
          await captureIoDbState("execute");
        }
        st.dmz = {
          enabled: true,
          internalIp: req.parameters.internalIp,
          wan: req.wan,
        };
        return { applied: true };
      },
      async onVerify(routerRow, req, _opts, st) {
        if (routerRow.id === routerLive.id) {
          await captureIoDbState("verify");
        }
        return {
          verified:
            st.dmz?.enabled === true &&
            st.dmz?.internalIp === req.parameters.internalIp &&
            st.dmz?.wan === req.wan,
        };
      },
    },
  });
  const serviceB = makeStatefulService({ stateByRouter: sharedState });

  const opsA = createRouterOperations({ db: dbA, routerService: serviceA });
  const opsB = createRouterOperations({ db: dbB, routerService: serviceB });

  // Seed two orphaned operations from dead processes:
  // 1) post-dispatch port_forward on routerOrphanPf -> should confirm via verify without execute
  const {
    rows: [orphanPf],
  } = await dbA.query(
    `INSERT INTO router_operations(
      company_id, router_id, user_id, config_version, type, parameters, idempotency_key, status, dispatched_at
    ) VALUES($1, $2, $3, 1, 'port_forward', '{"protocol":"tcp","externalPort":8443,"internalIp":"192.168.112.20","internalPort":443}'::jsonb, 'orphan-pf-post', 'running', now())
    RETURNING id`,
    [company.id, routerOrphanPf.id, operator.id],
  );
  // 2) pre-dispatch port_forward (dispatched_at IS NULL) -> must NOT auto-confirm; nothing was sent, so it fails without blocking
  const {
    rows: [orphanPre],
  } = await dbA.query(
    `INSERT INTO router_operations(
      company_id, router_id, user_id, config_version, type, parameters, idempotency_key, status, dispatched_at
    ) VALUES($1, $2, $3, 1, 'port_forward', '{"protocol":"tcp","externalPort":9443,"internalIp":"192.168.112.21","internalPort":443}'::jsonb, 'orphan-pf-pre', 'running', NULL)
    RETURNING id`,
    [company.id, routerOrphanPreDispatch.id, operator.id],
  );

  // Instance A reserves operation on routerLive and pauses right in the reserve-dispatch gap
  // (after Phase 1 commit, before dispatched_at & execute)
  const livePromise = opsA.execute({
    user: operator,
    companyId: company.id,
    routerId: routerLive.id,
    body: {
      type: "dmz",
      parameters: { internalIp: "192.168.112.50" },
      idempotencyKey: "live-gap-1",
    },
  });

  try {
    await enteredGap;

    // Confirm live row is visible in DB with status='running' and dispatched_at IS NULL
    const {
      rows: [liveRowDuringGap],
    } = await dbB.query(
      "SELECT id, status, dispatched_at FROM router_operations WHERE router_id=$1 AND idempotency_key='live-gap-1'",
      [routerLive.id],
    );
    assert.equal(liveRowDuringGap.status, "running");
    assert.equal(liveRowDuringGap.dispatched_at, null);

    // While Instance A holds the live op, Instance B enforces idempotency and 409 conflict
    const dupOnB = await opsB.execute({
      user: operator,
      companyId: company.id,
      routerId: routerLive.id,
      body: {
        type: "dmz",
        parameters: { internalIp: "192.168.112.50" },
        idempotencyKey: "live-gap-1",
      },
    });
    assert.equal(dupOnB.created, false);
    assert.equal(dupOnB.operation.id, liveRowDuringGap.id);
    assert.equal(dupOnB.operation.status, "running");

    await assert.rejects(
      () =>
        opsB.execute({
          user: operator,
          companyId: company.id,
          routerId: routerLive.id,
          body: {
            type: "conntrack_clear",
            parameters: {},
            idempotencyKey: "live-gap-other-key",
          },
        }),
      (err) => err.status === 409,
    );

    // Instance B starts up and runs reconcileInterrupted() on the same schema!
    const rec = await opsB.reconcileInterrupted();
    assert.equal(rec.checked, 2);
    assert.equal(rec.confirmed, 1);
    assert.equal(rec.failed, 1);
    assert.equal(rec.inconclusive, 0);

    // Instance B NEVER touched routerLive and NEVER re-sent execute() on any orphan
    assert.equal(
      serviceB.calls.some((c) => c.routerId === routerLive.id),
      false,
      "Instance B must not open or touch live router owned by Instance A",
    );
    assert.equal(
      serviceB.calls.some((c) => c.step === "execute"),
      false,
      "reconcileInterrupted must never call execute()",
    );
    assert.equal(
      serviceB.calls.some((c) => c.routerId === routerOrphanPreDispatch.id),
      false,
      "pre-dispatch orphan without dispatched_at must not be auto-verified",
    );

    // Live row must STILL be running!
    const {
      rows: [stillLive],
    } = await dbB.query("SELECT status FROM router_operations WHERE id=$1", [
      liveRowDuringGap.id,
    ]);
    assert.equal(stillLive.status, "running");

    // Orphan rows reached expected outcomes
    const {
      rows: [pfAfter],
    } = await dbB.query("SELECT status FROM router_operations WHERE id=$1", [orphanPf.id]);
    assert.equal(pfAfter.status, "confirmed");
    const {
      rows: [preAfter],
    } = await dbB.query("SELECT status, result FROM router_operations WHERE id=$1", [orphanPre.id]);
    assert.equal(preAfter.status, "failed");
    assert.equal(preAfter.result.code, "interrupted_before_send");
  } finally {
    releaseLiveOp();
  }

  const finished = await livePromise;
  assert.equal(finished.created, true);
  assert.equal(finished.operation.status, "confirmed");
  assert.equal(
    serviceA.calls.filter((c) => c.step === "execute" && c.routerId === routerLive.id).length,
    1,
  );

  // Verify NO open transaction during any remote I/O phase while advisory lock was held
  assert.deepEqual(
    ioSnapshots.map((s) => s.stage),
    ["openTarget", "readState", "execute", "verify"],
  );
  for (const snap of ioSnapshots) {
    assert.equal(snap.rows.length, 1, `${snap.stage} must use exactly 1 session connection`);
    assert.equal(snap.rows[0].state, "idle", `${snap.stage} must not hold an open transaction`);
    assert.equal(snap.rows[0].xact_start, null, `${snap.stage} xact_start must be null`);
    assert.equal(snap.rows[0].has_advisory_lock, true, `${snap.stage} must hold PG advisory lock`);
  }
});

test("durable pre-send milestone survives process crash after execute(), and new instance reconciles DMZ preserving previous_state without replay", async (t) => {
  const baseDb = await createTestDatabase(t);
  const { db: dbA, pool: poolA } = makePoolDb(t, baseDb.schema, {
    max: 2,
    applicationName: "corz-liveness-crash-a",
  });
  const { db: dbB } = makePoolDb(t, baseDb.schema, {
    max: 2,
    applicationName: "corz-liveness-crash-b",
  });

  const { operator, company, insertRouter } = await seedFixture(dbA);
  const router = await insertRouter("R-Crash", "192.168.112.30");

  const sharedState = new Map();
  sharedState.set(router.id, {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["wan1"],
    portForwards: [],
    dmz: { enabled: true, internalIp: "192.168.112.9", wan: "wan1", allowOverwrite: true },
    conntrackEntries: 5,
  });

  const serviceA = makeStatefulService({
    stateByRouter: sharedState,
    hooks: {
      async onExecute(_routerRow, req, _opts, st) {
        // Apply change on router, then simulate hard process crash by terminating
        // Instance A's PostgreSQL backend (without deadlocking on poolA.end() inside session).
        st.dmz = { enabled: true, internalIp: req.parameters.internalIp, wan: req.wan };
        const term = await dbB.query(
          `SELECT pg_terminate_backend(pid) AS terminated
           FROM pg_stat_activity
           WHERE application_name = 'corz-liveness-crash-a'
             AND pid <> pg_backend_pid()`,
        );
        assert.equal(term.rows.length, 1);
        assert.equal(term.rows[0].terminated, true);
        throw new Error("Simulated process crash after physical dispatch");
      },
    },
  });
  const serviceB = makeStatefulService({ stateByRouter: sharedState });

  const opsA = createRouterOperations({ db: dbA, routerService: serviceA });
  const opsB = createRouterOperations({ db: dbB, routerService: serviceB });

  await assert.rejects(() =>
    opsA.execute({
      user: operator,
      companyId: company.id,
      routerId: router.id,
      body: {
        type: "dmz",
        parameters: { internalIp: "192.168.112.50" },
        idempotencyKey: "crash-dmz-1",
      },
    }),
  );
  await poolA.end();

  // Immediately after crash, dispatched_at and sanitized previous_state must be durably committed
  const {
    rows: [crashedRow],
  } = await dbB.query(
    "SELECT id, status, dispatched_at, previous_state FROM router_operations WHERE router_id=$1 AND idempotency_key='crash-dmz-1'",
    [router.id],
  );
  assert.equal(crashedRow.status, "running");
  assert.ok(crashedRow.dispatched_at);
  assert.deepEqual(crashedRow.previous_state, {
    enabled: true,
    internalIp: "192.168.112.9",
    wan: "wan1",
  });

  // Instance B starts up and reconciles without replaying execute()
  const rec = await opsB.reconcileInterrupted();
  assert.equal(rec.checked, 1);
  assert.equal(rec.confirmed, 1);
  assert.equal(serviceB.calls.some((c) => c.step === "execute"), false);

  const {
    rows: [reconciledRow],
  } = await dbB.query("SELECT status, result FROM router_operations WHERE id=$1", [
    crashedRow.id,
  ]);
  assert.equal(reconciledRow.status, "confirmed");
  assert.equal(reconciledRow.result.reconciled, true);
  assert.deepEqual(reconciledRow.result.previousDmz, {
    enabled: true,
    internalIp: "192.168.112.9",
    wan: "wan1",
  });
});

test("pool max=1 makes full progress without starvation/deadlock across execute, openTarget, reconcileInterrupted, and timeouts", async (t) => {
  const baseDb = await createTestDatabase(t);
  const { db } = makePoolDb(t, baseDb.schema, { max: 1, connectionTimeoutMillis: 1500 });
  const { operator, company, insertRouter } = await seedFixture(db);
  const config = makeConfig();

  const router1 = await insertRouter("R-Pool1-A", "192.168.112.40");
  const router2 = await insertRouter("R-Pool1-B", "192.168.112.41");

  const {
    rows: [credRow1],
  } = await db.query("SELECT id FROM routers WHERE id=$1", [router1.id]);
  assert.equal(credRow1.id, router1.id);

  // Store encrypted credentials using real createRouterService so openTarget queries DB (assertNoActiveConflict + getEncryptedSecret)
  const sharedState = new Map();
  const realService = createRouterService({
    db,
    config,
    adapters: {
      "huawei:AR280:ssh": {
        brand: "huawei",
        model: "AR280",
        transport: "ssh",
        supportedActions() {
          return ["conntrack_clear", "port_forward", "dmz"];
        },
        async open({ target }) {
          const rid = target.host === "192.168.112.40" ? router1.id : router2.id;
          if (!sharedState.has(rid)) {
            sharedState.set(rid, {
              lanNetworks: ["192.168.112.0/24"],
              wanTargets: ["wan1"],
              portForwards: [],
              dmz: { enabled: false, internalIp: null, wan: null },
              conntrackEntries: 9,
            });
          }
          const st = sharedState.get(rid);
          return {
            async readState(_req, opts) {
              if (opts?.signal?.aborted) throw Object.assign(new Error("aborted"), { name: "AbortError" });
              return structuredClone(st);
            },
            async execute(req, opts) {
              if (opts?.signal?.aborted) throw Object.assign(new Error("aborted"), { name: "AbortError" });
              if (req.type === "dmz" && req.parameters?.internalIp === "192.168.112.250") {
                await new Promise((_resolve, reject) => {
                  opts?.signal?.addEventListener(
                    "abort",
                    () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })),
                    { once: true },
                  );
                });
              }
              if (req.type === "conntrack_clear") {
                const n = st.conntrackEntries;
                st.conntrackEntries = 0;
                return { clearedCount: n };
              }
              if (req.type === "port_forward") {
                st.portForwards.push({ ...req.parameters, wan: req.wan });
                return { applied: true };
              }
              return { applied: true };
            },
            async verify(req, opts) {
              if (opts?.signal?.aborted) throw Object.assign(new Error("aborted"), { name: "AbortError" });
              if (req.type === "conntrack_clear") return { verified: true };
              if (req.type === "port_forward") {
                return {
                  verified: st.portForwards.some(
                    (r) => r.externalPort === req.parameters.externalPort,
                  ),
                };
              }
              return { verified: false };
            },
            async close() {},
          };
        },
      },
    },
  });

  // Seed credentials via vault directly in router_credentials
  const { createRouterVault } = await import("../server/routers/credentials.mjs");
  const vault = createRouterVault(config.routerCredentialKey);
  await db.query(
    "INSERT INTO router_credentials(router_id, ciphertext, key_version) VALUES($1, $2, 1), ($3, $4, 1)",
    [router1.id, vault.seal("secret-1", router1.id), router2.id, vault.seal("secret-2", router2.id)],
  );

  const ops = createRouterOperations({
    db,
    routerService: realService,
    operationTimeoutMs: 500,
  });

  // Execute via real createRouterService.openTarget on pool max=1
  const res1 = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router1.id,
    body: { type: "conntrack_clear", parameters: {}, idempotencyKey: "pool1-clear" },
  });
  assert.equal(res1.operation.status, "confirmed");
  assert.equal(res1.operation.result.clearedCount, 9);

  // Seed orphan on router2 with rule present on device, then reconcile on pool max=1
  sharedState.set(router2.id, {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["wan1"],
    portForwards: [
      {
        protocol: "tcp",
        externalPort: 7000,
        internalIp: "192.168.112.22",
        internalPort: 7000,
        wan: "wan1",
      },
    ],
    dmz: { enabled: false, internalIp: null, wan: null },
    conntrackEntries: 3,
  });
  const {
    rows: [orphanR2],
  } = await db.query(
    `INSERT INTO router_operations(
      company_id, router_id, user_id, config_version, type, parameters, idempotency_key, status, dispatched_at
    ) VALUES($1, $2, $3, 1, 'port_forward', '{"protocol":"tcp","externalPort":7000,"internalIp":"192.168.112.22","internalPort":7000}'::jsonb, 'pool1-orphan', 'running', now())
    RETURNING id`,
    [company.id, router2.id, operator.id],
  );

  const rec = await ops.reconcileInterrupted();
  assert.equal(rec.confirmed, 1);
  const {
    rows: [r2After],
  } = await db.query("SELECT status FROM router_operations WHERE id=$1", [orphanR2.id]);
  assert.equal(r2After.status, "confirmed");

  // Post-send timeout on pool max=1 must finalize as inconclusive without deadlocking the pool
  const timedOutPool1 = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router1.id,
    body: {
      type: "dmz",
      parameters: { internalIp: "192.168.112.250" },
      idempotencyKey: "pool1-timeout-dmz",
    },
  });
  assert.equal(timedOutPool1.operation.status, "inconclusive");
  assert.equal(timedOutPool1.operation.result.code, "post_send_timeout");
});

test("pre-send timeout or user deactivation during readState aborts cleanly as failed without dispatched_at or execute()", async (t) => {
  const baseDb = await createTestDatabase(t);
  const { db } = makePoolDb(t, baseDb.schema, { max: 2 });
  const { operator, company, insertRouter } = await seedFixture(db);
  const router = await insertRouter("R-PreFail", "192.168.112.60");

  let executeCalls = 0;
  let closeCalls = 0;
  const service = makeStatefulService({
    hooks: {
      async onReadState(_routerRow, _req, { signal }) {
        if (signal.aborted) {
          throw Object.assign(new Error("aborted"), { name: "AbortError" });
        }
        await new Promise((_resolve, reject) => {
          signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })), {
            once: true,
          });
        });
      },
      async onExecute() {
        executeCalls++;
        return { clearedCount: 1 };
      },
    },
  });
  const origOpen = service.openTarget.bind(service);
  service.openTarget = async (r, opts) => {
    const h = await origOpen(r, opts);
    return {
      ...h,
      close() {
        closeCalls++;
        throw new Error("sync close error must not break cleanup");
      },
    };
  };

  const ops = createRouterOperations({ db, routerService: service, operationTimeoutMs: 60 });
  const timedOut = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router.id,
    body: { type: "conntrack_clear", parameters: {}, idempotencyKey: "timeout-presend" },
  });
  assert.equal(timedOut.operation.status, "failed");
  assert.equal(timedOut.operation.result.code, "timeout");
  assert.equal(executeCalls, 0);
  assert.equal(closeCalls, 1);
  const {
    rows: [row1],
  } = await db.query("SELECT dispatched_at FROM router_operations WHERE id=$1", [timedOut.operation.id]);
  assert.equal(row1.dispatched_at, null);

  // Now test user disabled during readState -> Phase 2B aborts as failed without dispatched_at or execute()
  const service2 = makeStatefulService({
    hooks: {
      async onReadState(_routerRow, _req, _opts, st) {
        await db.query("UPDATE users SET status='disabled' WHERE id=$1", [operator.id]);
        return structuredClone(st);
      },
      async onExecute() {
        executeCalls++;
        return { clearedCount: 1 };
      },
    },
  });
  const ops2 = createRouterOperations({ db, routerService: service2 });
  const userDisabled = await ops2.execute({
    user: operator,
    companyId: company.id,
    routerId: router.id,
    body: { type: "conntrack_clear", parameters: {}, idempotencyKey: "disabled-presend" },
  });
  assert.equal(userDisabled.operation.status, "failed");
  assert.equal(userDisabled.operation.result.code, "precondition_failed");
  assert.equal(executeCalls, 0);
  const {
    rows: [row2],
  } = await db.query("SELECT dispatched_at FROM router_operations WHERE id=$1", [userDisabled.operation.id]);
  assert.equal(row2.dispatched_at, null);
});

test("unknown reported state fails safely pre-send, wildcard/unknown rules conflict, DMZ precedence coexists, and Huawei unrecognized output is error not identity_mismatch", async (t) => {
  const baseDb = await createTestDatabase(t);
  const { db } = makePoolDb(t, baseDb.schema, { max: 2 });
  const { operator, company, insertRouter } = await seedFixture(db);
  const router = await insertRouter("R-NAT", "192.168.112.70", {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["2001:db8:1::1", "wan1"],
  });

  // checkNatCompatibility normalizes interface CIDR with host bits and IPv6 WANs
  const natCheck = checkNatCompatibility({
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["2001:db8:1::1", "wan1"],
    observedState: {
      lanNetworks: ["192.168.112.1/24"],
      wanTargets: ["2001:0db8:0001:0000:0000:0000:0000:0001", "wan1"],
    },
  });
  assert.equal(natCheck.ready, true);

  let executeCalls = 0;
  let nextReadState = null;
  const service = makeStatefulService({
    hooks: {
      async onReadState() {
        return nextReadState;
      },
      async onExecute(_routerRow, req, _opts, st) {
        executeCalls++;
        if (req.type === "port_forward") {
          st.portForwards.push({
            protocol: req.parameters.protocol,
            externalPort: req.parameters.externalPort,
            internalIp: req.parameters.internalIp,
            internalPort: req.parameters.internalPort,
            wan: req.wan,
          });
        }
        return { applied: true };
      },
    },
  });
  const ops = createRouterOperations({ db, routerService: service });

  // Unknown readState (null or missing portForwards/dmz/lanNetworks) must fail pre-send for NAT ops
  for (const [idx, state] of [
    null,
    { lanNetworks: ["192.168.112.0/24"], wanTargets: ["wan1"] }, // missing portForwards
    { portForwards: [], dmz: { enabled: false } }, // missing lanNetworks/wanTargets
  ].entries()) {
    nextReadState = state;
    const res = await ops.execute({
      user: operator,
      companyId: company.id,
      routerId: router.id,
      body: {
        type: "port_forward",
        parameters: {
          protocol: "tcp",
          externalPort: 8000 + idx,
          internalIp: "192.168.112.20",
          internalPort: 80,
          wan: "wan1",
        },
        idempotencyKey: `unknown-pf-${idx}`,
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(executeCalls, 0);
  }

  // Coexisting DMZ + port_forward succeeds when precedence is valid, fails if dmz.blocksPortForwards=true
  nextReadState = {
    lanNetworks: ["192.168.112.1/24"],
    wanTargets: ["2001:0db8:0001::1", "wan1"],
    portForwards: [],
    dmz: { enabled: true, internalIp: "192.168.112.99", wan: "wan1" },
  };
  const coexistRes = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router.id,
    body: {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "2001:0db8:0001::1",
      },
      idempotencyKey: "coexist-pf-1",
    },
  });
  assert.equal(coexistRes.operation.status, "confirmed");
  assert.equal(executeCalls, 1);

  nextReadState = {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["2001:db8:1::1", "wan1"],
    portForwards: [],
    dmz: { enabled: true, internalIp: "192.168.112.99", wan: "wan1", blocksPortForwards: true },
  };
  const blockedByDmzRes = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router.id,
    body: {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8444,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "wan1",
      },
      idempotencyKey: "blocked-by-dmz-1",
    },
  });
  assert.equal(blockedByDmzRes.operation.status, "failed");
  assert.equal(blockedByDmzRes.operation.result.code, "rule_conflict");
  assert.equal(executeCalls, 1);

  // Unknown/wildcard protocol on same port & WAN conflicts
  nextReadState = {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["2001:db8:1::1", "wan1"],
    portForwards: [{ protocol: "", externalPort: 8443, wan: "wan1" }],
    dmz: { enabled: false, internalIp: null, wan: null },
  };
  const unknownProtoRes = await ops.execute({
    user: operator,
    companyId: company.id,
    routerId: router.id,
    body: {
      type: "port_forward",
      parameters: {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "wan1",
      },
      idempotencyKey: "unknown-proto-conflict",
    },
  });
  assert.equal(unknownProtoRes.operation.status, "failed");
  assert.equal(unknownProtoRes.operation.result.code, "rule_conflict");
  assert.equal(executeCalls, 1);

  // Huawei adapter: completely unrecognized output returns 'error', not 'identity_mismatch'
  const makeSsh = (output) => () => {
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
        const sh = new Map();
        const stream = {
          on(ev, fn) {
            sh.set(ev, fn);
            return stream;
          },
          stderr: { on() {} },
        };
        cb(null, stream);
        queueMicrotask(() => {
          sh.get("data")?.(Buffer.from(output));
          sh.get("close")?.(0);
        });
      },
      end() {},
      destroy() {},
    };
    return client;
  };

  const garbageRes = await createHuaweiAr280Adapter({
    sshClientFactory: makeSsh("<<<unrecognized cli prompt>>>"),
  }).testConnection({
    target: { host: "192.168.112.70", port: 22, model: "AR280" },
    credentials: { username: "corz_ro", password: "secret" },
    trust: { sshHostFingerprint: FINGERPRINT },
    timeoutMs: 500,
  });
  assert.equal(garbageRes.status, "error");
});
