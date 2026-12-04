import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { generate } from "otplib";
import { createTestDatabase } from "./postgres-fixture.mjs";
import { createApp } from "../server/app.mjs";
import { openDatabase } from "../server/db.mjs";
import { HUAWEI_AR280_SUPPORTED_FIRMWARE } from "../server/routers/adapters/huawei-ar280.mjs";

const ORIGIN = "http://localhost:3080";
const PASSWORD = "stage1-integration-password-9911";
const FINGERPRINT = `SHA256:${createHash("sha256").update(Buffer.from("stage1-host-key")).digest("base64").replace(/=+$/, "")}`;

function createClient(port) {
  let cookie = "";
  let csrf = "";
  return async (path, body, method = body ? "POST" : "GET") => {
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

test("stage 1 integration: real createApp + isolated PostgreSQL + narrow DI fake adapter", async (t) => {
  const database = await createTestDatabase(t);
  const db = openDatabase(database);
  const config = {
    nodeEnv: "test",
    appOrigin: ORIGIN,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "stage1-setup-token-long-enough",
    retentionDays: 90,
    routerCredentialKey: randomBytes(32).toString("base64"),
    routerManagementCidrs: ["192.168.112.0/24"],
    routerConnectTimeoutMs: 1000,
    routerHttpsTrustProfiles: {},
    routerCompanyRoutes: {},
  };

  const fakeHuaweiAdapter = {
    brand: "huawei",
    model: "AR280",
    transport: "ssh",
    supportedActions() {
      return ["conntrack_clear", "port_forward", "dmz"];
    },
    async testConnection() {
      return {
        status: "valid",
        firmware: HUAWEI_AR280_SUPPORTED_FIRMWARE,
        identity: "AR280-STAGE1",
        observedState: {
          lanNetworks: ["192.168.112.0/24"],
          wanTargets: ["GigabitEthernet0/0/1"],
        },
      };
    },
  };

  const app = createApp({
    config,
    db,
    resolver: { status: async () => ({ version: "test", protection_enabled: true }) },
    sync: { status: () => ({}), run: async () => {} },
    blocks: { list: async () => ({ items: [] }) },
    routerAdapters: {
      "huawei:AR280:ssh": fakeHuaweiAdapter,
    },
  });

  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  // 1. Bootstrap admin + MFA
  const admin = createClient(port);
  const setup = await admin("/setup", {
    name: "Admin Integracao",
    username: "admin.int",
    password: PASSWORD,
    token: config.setupToken,
  });
  assert.equal(setup.status, 200);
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

  // 2. Create companies A and B
  const compA = await admin("/companies", { name: "Empresa Alfa" });
  const compB = await admin("/companies", { name: "Empresa Beta" });
  assert.equal(compA.status, 201);
  assert.equal(compB.status, 201);

  // 3. Invite operator A, viewer A, and global viewer; activate all
  const opInvite = await admin("/users", {
    name: "Operador Alfa",
    username: "op.alfa",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "operator",
  });
  const viewerAInvite = await admin("/users", {
    name: "Leitor Alfa",
    username: "view.alfa",
    role: "company_member",
    companyId: compA.data.id,
    companyRole: "viewer",
  });
  const globalViewerInvite = await admin("/users", {
    name: "Leitor Global",
    username: "view.global",
    role: "viewer",
  });
  assert.equal(opInvite.status, 201);
  assert.equal(viewerAInvite.status, 201);
  assert.equal(globalViewerInvite.status, 201);

  const opA = createClient(port);
  assert.equal(
    (await opA("/auth/activate", { token: opInvite.data.token, password: PASSWORD })).status,
    200,
  );
  const viewA = createClient(port);
  assert.equal(
    (await viewA("/auth/activate", { token: viewerAInvite.data.token, password: PASSWORD })).status,
    200,
  );
  const globalViewer = createClient(port);
  assert.equal(
    (await globalViewer("/auth/activate", { token: globalViewerInvite.data.token, password: PASSWORD })).status,
    200,
  );

  // 4. Stale strong_at triggers reauth 403 on POST router, then reauth restores 201
  await db.query("UPDATE sessions SET strong_at = $1 WHERE user_id = $2", [
    Date.now() - 10 * 60000,
    mfaDone.data.user.id,
  ]);
  const routerBodyA = {
    name: "AR280 Matriz",
    brand: "huawei",
    model: "AR280",
    managementHost: "192.168.112.10",
    managementPort: 22,
    transport: "ssh",
    username: "corz_ro",
    password: "router-secret-password",
    sshHostFingerprint: FINGERPRINT,
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["GigabitEthernet0/0/1"],
  };
  const staleRes = await admin(`/companies/${compA.data.id}/routers`, routerBodyA);
  assert.equal(staleRes.status, 403);
  assert.match(staleRes.data.error, /reautent/i);

  const reauthRes = await admin("/auth/reauth", {
    password: PASSWORD,
    code: await generate({ secret: mfaInit.data.secret }),
  });
  assert.equal(reauthRes.status, 200);

  const routerA = await admin(`/companies/${compA.data.id}/routers`, routerBodyA);
  assert.equal(routerA.status, 201);
  assert.equal(routerA.data.hasCredential, true);
  assert.equal(Object.hasOwn(routerA.data, "password"), false);
  assert.equal(Object.hasOwn(routerA.data, "sshHostFingerprint"), false);

  // Verify migration 003 ciphertext column persisted
  const credRow = await db.query(
    "SELECT ciphertext, secret_ref, key_version FROM router_credentials WHERE router_id = $1",
    [routerA.data.id],
  );
  assert.equal(credRow.rows.length, 1);
  assert.ok(credRow.rows[0].ciphertext.startsWith("v1."));
  assert.equal(credRow.rows[0].secret_ref, null);
  assert.equal(credRow.rows[0].key_version, 1);

  const routerB = await admin(`/companies/${compB.data.id}/routers`, {
    ...routerBodyA,
    name: "AR280 Filial",
    managementHost: "192.168.112.11",
  });
  assert.equal(routerB.status, 201);

  // 5. Operator runs connection-test through real createApp + narrow DI fake adapter
  const tested = await opA(
    `/companies/${compA.data.id}/routers/${routerA.data.id}/connection-test`,
    {},
  );
  assert.equal(tested.status, 200);
  assert.equal(tested.data.connectionStatus, "valid");
  assert.equal(tested.data.firmware, HUAWEI_AR280_SUPPORTED_FIRMWARE);
  assert.deepEqual(tested.data.availableActions, [
    "conntrack_clear",
    "port_forward",
    "dmz",
  ]);

  // 6. RBAC, DNS isolation, and scope-before-role ordering
  assert.equal((await globalViewer("/status")).status, 200);
  assert.equal((await globalViewer("/companies")).status, 403);
  assert.equal((await globalViewer(`/companies/${compA.data.id}/routers`)).status, 403);

  assert.equal((await opA("/status")).status, 403);
  assert.equal((await viewA("/overview")).status, 403);

  // Viewer in A gets 404 for router B under company A URL (scope checked before role 403)
  assert.equal(
    (await viewA(`/companies/${compA.data.id}/routers/${routerB.data.id}/connection-test`, {})).status,
    404,
  );
  assert.equal(
    (await viewA(`/companies/${compA.data.id}/routers/${routerB.data.id}`, { name: "x" }, "PATCH")).status,
    404,
  );
  // Viewer in A gets 403 for router A
  assert.equal(
    (await viewA(`/companies/${compA.data.id}/routers/${routerA.data.id}/connection-test`, {})).status,
    403,
  );

  // 7. Cosmetic PATCH preserves valid test; relevant PATCH bumps configVersion & invalidates
  const cosmeticPatch = await admin(
    `/companies/${compA.data.id}/routers/${routerA.data.id}`,
    { name: "AR280 Matriz Atualizado" },
    "PATCH",
  );
  assert.equal(cosmeticPatch.status, 200);
  assert.equal(cosmeticPatch.data.connectionStatus, "valid");
  assert.equal(cosmeticPatch.data.configVersion, 1);

  const relevantPatch = await admin(
    `/companies/${compA.data.id}/routers/${routerA.data.id}`,
    { managementPort: 2222 },
    "PATCH",
  );
  assert.equal(relevantPatch.status, 200);
  assert.equal(relevantPatch.data.configVersion, 2);
  assert.equal(relevantPatch.data.connectionStatus, "untested");
  assert.deepEqual(relevantPatch.data.availableActions, []);

  // 8. Membership revocation takes effect immediately in active session
  const revoked = await admin(
    `/companies/${compA.data.id}/members/${opInvite.data.user.id}`,
    {},
    "DELETE",
  );
  assert.equal(revoked.status, 200);
  assert.deepEqual((await opA("/companies")).data.items, []);
  assert.equal((await opA(`/companies/${compA.data.id}/routers`)).status, 404);
});
