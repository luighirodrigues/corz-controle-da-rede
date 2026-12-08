import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { generate } from "otplib";
import { createTestDatabase } from "./postgres-fixture.mjs";
import { createApp } from "../server/app.mjs";
import { openDatabase } from "../server/db.mjs";
import {
  ACCESS_DENIED_ACTION,
  classifyAccessDenial,
  createAccessDeniedAudit,
  extractRouteIds,
} from "../server/security-audit.mjs";

const ORIGIN = "http://localhost:3080";
const PASSWORD = "denied-audit-password-5521";
const FINGERPRINT = `SHA256:${createHash("sha256").update("denied-audit-host-key").digest("base64").replace(/=+$/, "")}`;

function createClient(port) {
  let cookie = "";
  let csrf = "";
  const call = async (path, body, method = body !== undefined ? "POST" : "GET", { sendCsrf = true } = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}/api${path}`, {
      method,
      headers: {
        origin: ORIGIN,
        cookie,
        "content-type": "application/json",
        ...(sendCsrf ? { "x-csrf-token": csrf } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookie = res.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    const data = await res.json();
    if (data.csrfToken) csrf = data.csrfToken;
    return { status: res.status, data };
  };
  return call;
}

async function deniedRows(db) {
  const { rows } = await db.query(
    "SELECT actor, target, action, result, detail FROM security_audit WHERE action=$1 ORDER BY id",
    [ACCESS_DENIED_ACTION],
  );
  return rows;
}

test("tentativas negadas de usuários autenticados entram na auditoria com rota, motivo, IDs e contagem; reauth, 401, admin e rota inexistente ficam de fora", async (t) => {
  const database = await createTestDatabase(t);
  const db = openDatabase(database);
  const config = {
    nodeEnv: "test",
    appOrigin: ORIGIN,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "denied-audit-setup-token-long",
    retentionDays: 90,
    routerCredentialKey: randomBytes(32).toString("base64"),
    routerManagementCidrs: ["192.168.112.0/24"],
    routerConnectTimeoutMs: 1000,
    routerHttpsTrustProfiles: {},
    routerCompanyRoutes: {},
  };
  const app = createApp({
    config,
    db,
    resolver: { status: async () => ({ version: "test", protection_enabled: true }) },
    sync: { status: () => ({}), run: async () => {} },
    blocks: { list: async () => ({ items: [] }) },
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  t.after(() => new Promise((r) => server.close(r)));
  const port = server.address().port;

  const admin = createClient(port);
  assert.equal(
    (await admin("/setup", { name: "Admin", username: "admin.audit", password: PASSWORD, token: config.setupToken })).status,
    200,
  );
  const mfa = await admin("/auth/mfa/enable", { password: PASSWORD });
  assert.equal(
    (await admin("/auth/mfa/confirm", { challengeToken: mfa.data.challengeToken, code: await generate({ secret: mfa.data.secret }) })).status,
    200,
  );

  const compA = (await admin("/companies", { name: "Empresa A" })).data;
  const compB = (await admin("/companies", { name: "Empresa B" })).data;
  const invite = async (username, extra) =>
    (await admin("/users", { name: username, username, ...extra })).data.token;
  const activated = async (token) => {
    const client = createClient(port);
    assert.equal((await client("/auth/activate", { token, password: PASSWORD })).status, 200);
    return client;
  };
  const opA = await activated(await invite("op.a", { role: "company_member", companyId: compA.id, companyRole: "operator" }));
  const viewA = await activated(await invite("view.a", { role: "company_member", companyId: compA.id, companyRole: "viewer" }));
  const opB = await activated(await invite("op.b", { role: "company_member", companyId: compB.id, companyRole: "operator" }));
  const globalViewer = await activated(await invite("view.global", { role: "viewer" }));
  const ids = Object.fromEntries(
    (await db.query("SELECT id, username FROM users")).rows.map((row) => [row.username, row.id]),
  );

  const routerA = (
    await admin(`/companies/${compA.id}/routers`, {
      name: "AR280 A",
      brand: "huawei",
      model: "AR280",
      managementHost: "192.168.112.10",
      managementPort: 22,
      transport: "ssh",
      username: "corz_ro",
      password: "router-secret-a",
      sshHostFingerprint: FINGERPRINT,
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["GigabitEthernet0/0/1"],
    })
  ).data;
  assert.ok(routerA.id);
  const opsPath = `/companies/${compA.id}/routers/${routerA.id}/operations`;
  const clearBody = (key) => ({ type: "conntrack_clear", parameters: {}, idempotencyKey: key });

  // Nada foi registrado até aqui: o fluxo normal não gera "access.denied".
  assert.deepEqual(await deniedRows(database), []);

  // 1. Operador da empresa B tenta ler o histórico do roteador da A: 404 (fora do escopo).
  assert.equal((await opB(`${opsPath}?limit=5`)).status, 404);
  // 2. Leitor da A tenta executar: 403 (papel).
  assert.equal((await viewA(opsPath, clearBody("denied-viewer"))).status, 403);
  // 3. Viewer global (sem empresa) tenta ler o histórico: 403.
  assert.equal((await globalViewer(opsPath)).status, 403);
  // 4. Leitor da A envia formulário sem o token CSRF: 403.
  assert.equal((await viewA(opsPath, clearBody("denied-csrf"), "POST", { sendCsrf: false })).status, 403);
  // 5. ID malformado no caminho: 404 com o ID marcado como inválido, nunca o texto enviado.
  assert.equal((await opB(`/companies/x'or'1/routers/${routerA.id}/operations`)).status, 404);

  let rows = await deniedRows(database);
  assert.equal(rows.length, 5);
  const [outOfScope, viewerExec, globalRead, csrf, malformed] = rows;

  assert.equal(outOfScope.actor, ids["op.b"]);
  assert.equal(outOfScope.result, "denied");
  assert.equal(outOfScope.target, routerA.id);
  assert.deepEqual(
    { ...outOfScope.detail, firstAt: undefined, lastAt: undefined },
    {
      method: "GET",
      route: "/api/companies/:companyId/routers/:routerId/operations",
      status: 404,
      reason: "out_of_scope",
      companyId: compA.id,
      routerId: routerA.id,
      count: 1,
      firstAt: undefined,
      lastAt: undefined,
    },
  );

  assert.equal(viewerExec.actor, ids["view.a"]);
  assert.equal(viewerExec.detail.method, "POST");
  assert.equal(viewerExec.detail.status, 403);
  assert.equal(viewerExec.detail.reason, "forbidden");

  assert.equal(globalRead.actor, ids["view.global"]);
  assert.equal(globalRead.detail.reason, "forbidden");

  assert.equal(csrf.actor, ids["view.a"]);
  assert.equal(csrf.detail.reason, "csrf");
  assert.equal(csrf.detail.route, null);
  assert.equal(csrf.detail.path, "/api/companies/:id/routers/:id/operations");

  assert.equal(malformed.detail.companyId, "invalid");
  assert.equal(malformed.detail.routerId, routerA.id);
  assert.equal(malformed.target, routerA.id);
  assert.equal(JSON.stringify(malformed.detail).includes("or'1"), false);

  // Repetição da mesma tentativa atualiza a contagem da mesma linha.
  for (let i = 0; i < 3; i++) {
    assert.equal((await opB(`${opsPath}?limit=5`)).status, 404);
  }
  rows = await deniedRows(database);
  assert.equal(rows.length, 5);
  assert.equal(rows[0].detail.count, 4);
  assert.ok(Number(rows[0].detail.lastAt) >= Number(rows[0].detail.firstAt));

  // Não contam como negação: pedido de reautenticação, sem sessão, admin com ID inexistente,
  // rota inexistente e recurso permitido.
  await db.query("UPDATE sessions SET strong_at = $1", [Date.now() - 10 * 60000]);
  const reauth = await opA(opsPath, clearBody("denied-reauth"));
  assert.equal(reauth.status, 403);
  assert.equal(reauth.data.error, "Reautentique para continuar.");
  const anonymous = createClient(port);
  assert.equal((await anonymous(opsPath)).status, 401);
  assert.equal((await admin(`/companies/${compA.id}/routers/999999/operations`)).status, 404);
  assert.equal((await viewA("/rota-que-nao-existe/1")).status, 404);
  assert.equal((await viewA(opsPath)).status, 200);
  assert.equal((await deniedRows(database)).length, 5);

  // O administrador lê o detalhe pela API de auditoria de segurança.
  await db.query("UPDATE sessions SET strong_at = $1", [Date.now()]);
  const audit = await admin("/security-audit");
  assert.equal(audit.status, 200);
  const listed = audit.data.items.filter((item) => item.action === ACCESS_DENIED_ACTION);
  assert.equal(listed.length, 5);
  assert.ok(listed.every((item) => item.detail && item.result === "denied"));
  // Nenhuma credencial do roteador vaza na auditoria.
  assert.equal(JSON.stringify(audit.data).includes("router-secret-a"), false);
});

test("auditoria de negação: classificação, extração de IDs, janela de repetição e falha ao gravar não mudam a resposta", async (t) => {
  const user = { id: 7, role: "company_member" };
  const route = { path: "/companies/:companyId/routers/:routerId" };
  assert.equal(classifyAccessDenial({ status: 403 }, { user }), "forbidden");
  assert.equal(classifyAccessDenial({ status: 403, code: "CSRF_INVALID" }, { user }), "csrf");
  assert.equal(classifyAccessDenial({ status: 403, code: "REAUTH_REQUIRED" }, { user }), null);
  assert.equal(classifyAccessDenial({ status: 403 }, {}), null);
  assert.equal(classifyAccessDenial({ status: 401 }, { user }), null);
  assert.equal(classifyAccessDenial({ status: 404 }, { user, route, path: "/companies/1/routers/2" }), "out_of_scope");
  assert.equal(classifyAccessDenial({ status: 404 }, { user, path: "/x/1" }), null);
  assert.equal(classifyAccessDenial({ status: 404 }, { user: { id: 1, role: "admin" }, route, path: "/companies/1/routers/2" }), null);
  assert.equal(classifyAccessDenial({ status: 404 }, { user, route: { path: "/companies" }, path: "/companies" }), null);
  assert.equal(classifyAccessDenial({ status: 409 }, { user, route, path: "/companies/1/routers/2" }), null);

  assert.deepEqual(extractRouteIds("/users/:id/reset", "/users/12/reset"), { userId: 12 });
  assert.deepEqual(extractRouteIds(route.path, "/companies/0/routers/99999999999"), { companyId: "invalid", routerId: "invalid" });
  assert.deepEqual(extractRouteIds(route.path, "/companies/1"), {});

  const database = await createTestDatabase(t);
  let clock = 1_000_000;
  const recorder = createAccessDeniedAudit({ db: database, now: () => clock, windowMs: 1000 });
  const req = (path = "/companies/1/routers/2") => ({
    user,
    method: "GET",
    baseUrl: "/api",
    route,
    path,
    ip: "10.0.0.5",
    requestId: "req-1",
  });
  const denied = { status: 404 };
  const first = await recorder.record(req(), denied);
  clock += 500;
  const again = await recorder.record(req(), denied);
  assert.equal(again.id, first.id);
  assert.equal(again.count, 2);
  // Outro recurso: outra linha.
  const other = await recorder.record(req("/companies/1/routers/3"), denied);
  assert.notEqual(other.id, first.id);
  // Fora da janela: nova linha para a mesma tentativa.
  clock += 1000;
  const later = await recorder.record(req(), denied);
  assert.notEqual(later.id, first.id);
  assert.equal(later.count, 1);
  const { rows } = await database.query("SELECT id, detail FROM security_audit ORDER BY id");
  assert.equal(rows.length, 3);
  assert.equal(rows[0].detail.count, 2);
  assert.equal(Number(rows[0].detail.lastAt), 1_000_500);
  // Não é negação: nada gravado.
  assert.equal(await recorder.record(req(), { status: 409 }), null);

  // Falha ao gravar a auditoria: o mesmo erro segue para a resposta.
  const errors = [];
  const broken = createAccessDeniedAudit({
    db: { query: async () => { throw new Error("db fora"); } },
    logger: { error: (message) => errors.push(message) },
  });
  const original = { status: 403 };
  const forwarded = await new Promise((resolve) => broken.middleware(original, req(), {}, resolve));
  assert.equal(forwarded, original);
  assert.equal(errors.length, 1);
  assert.equal(errors[0].includes("db fora"), false);
});
