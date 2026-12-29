import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createHuaweiAr280Adapter,
  HUAWEI_APPROVED_FIRMWARES,
  HUAWEI_AR280_SUPPORTED_FIRMWARE,
} from "../server/routers/adapters/huawei-ar280.mjs";
import { createAdapterRegistry } from "../server/routers/adapters/index.mjs";
import { openMdcliSession } from "../server/routers/adapters/huawei-mdcli.mjs";
import { createRouterVault } from "../server/routers/credentials.mjs";
import { createRouterOperations } from "../server/routers/operations.mjs";
import { createRouterService } from "../server/routers/service.mjs";
import { createHuaweiDevice, MAX_USERS, ROUTER_LAN_IP } from "./huawei-device-sim.mjs";
import { createHuaweiSshFactory } from "./huawei-mdcli-sim.mjs";
import { createTestDatabase } from "./postgres-fixture.mjs";

const FINGERPRINT = `SHA256:${createHash("sha256").update("fixture-host-key-1").digest("base64").replace(/=+$/, "")}`;
const HOST = "192.168.99.177";
const WAN = "GE0/0/4";
const PC = "192.168.112.177";
const PROFILE = { model: "AR280", firmware: HUAWEI_AR280_SUPPORTED_FIRMWARE };
const TOPOLOGY = { lanNetworks: ["192.168.112.0/24"], wanTargets: [WAN] };
const ACTIONS = ["conntrack_clear", "port_forward", "dmz", "port_forward_remove", "dmz_remove"];
const PF = { protocol: "tcp", externalPort: 18080, internalIp: PC, internalPort: 8080, wan: WAN };
const DMZ = { internalIp: PC, wan: WAN };

const mapping = (name, { wan = WAN, ip = PC, protocol, port, end, internalPort } = {}) => ({
  name,
  ...(protocol ? { protocol } : {}),
  "reverse-enable": false,
  global: { "interface-name": wan },
  ...(port ? { "global-port": { "start-port": port, ...(end ? { "end-port": end } : {}) } } : {}),
  inside: { "start-ip": ip },
  ...(internalPort ? { "inside-port": { "start-port": internalPort } } : {}),
});
const PF_NAME = "corz-panel:pf:v1;GE0_0_4;tcp;18080";
const DMZ_NAME = "corz-panel:dmz:v1;GE0_0_4";
const pfRule = (over = {}) => mapping(PF_NAME, { protocol: "tcp", port: 18080, internalPort: 8080, ...over });
const dmzRules = (ports = [22, 80, 443]) => [
  ...ports.map((port) =>
    mapping(`corz-panel:dmz-mgmt:v1;GE0_0_4;${port}`, {
      ip: ROUTER_LAN_IP,
      protocol: "tcp",
      port,
      internalPort: port,
    }),
  ),
  mapping(DMZ_NAME),
];
const EXCEPTIONS = dmzRules().slice(0, 3);
const MANUAL = mapping("camera", { protocol: "tcp", port: 9000, internalPort: 9000 });
const byName = (rules) => [...rules].sort((a, b) => a.name.localeCompare(b.name));
const sessions = (count, first = 1) =>
  Array.from({ length: count }, (_, i) => ({
    protocol: "tcp",
    "session-index": first + i,
    "source-ipv4": PC,
    "source-port": 40000,
    "dest-ipv4": "203.0.113.10",
    "dest-port": 443,
  }));

// Mesma ordem do orquestrador: abre, lê, executa e confere, tudo no mesmo prazo.
function bench(device, { sim = {}, port = 22, benchHost = HOST, approvedFirmwares } = {}) {
  const factory = createHuaweiSshFactory({ device, ...sim });
  const adapter = createHuaweiAr280Adapter({ sshClientFactory: factory, benchHost, approvedFirmwares });
  const open = () =>
    adapter.open({
      target: { host: HOST, port, model: "AR280" },
      credentials: { username: "corz", password: "secret" },
      trust: { sshHostFingerprint: FINGERPRINT },
      expectedProfile: PROFILE,
      timeoutMs: 1000,
    });
  async function operate(type, parameters = {}, { limitMs = 5000, beforeExecute } = {}) {
    const signal = AbortSignal.timeout(limitMs);
    const request = { type, parameters, wan: parameters.wan, ...TOPOLOGY };
    const handle = await open();
    try {
      const state = await handle.readState(request, { signal });
      beforeExecute?.();
      const executeResult = await handle.execute(request, { signal });
      const result = await handle.verify({ ...request, executeResult }, { signal });
      return { state, executeResult, ...result };
    } finally {
      await handle.close();
    }
  }
  const reconcile = async (type, parameters = {}) => {
    const handle = await open();
    try {
      return await handle.verify({ type, parameters, wan: parameters.wan, reconcile: true });
    } finally {
      await handle.close();
    }
  };
  const sent = (command) => factory.log.commands.filter((item) => item === command).length;
  return { adapter, factory, open, operate, reconcile, sent, log: factory.log };
}

const fails = (code, preSend) => (error) => {
  assert.equal(error.code, code, error.message);
  assert.equal(error.preSend, preSend, `${code} preSend`);
  return true;
};

function assertClean(device, rules) {
  for (const source of ["running", "candidate", "startup"]) {
    assert.deepEqual(byName(device[source]), byName(rules), source);
  }
}

test("AR280: redirecionamento é criado, gravado, listado e removido sem tocar nas regras dos outros", async () => {
  const device = createHuaweiDevice({ mappings: [MANUAL] });
  const router = bench(device);

  assert.equal((await router.operate("port_forward", PF)).verified, true);
  assertClean(device, [MANUAL, pfRule()]);
  assert.deepEqual([device.commits, device.saves], [1, 1]);

  const handle = await router.open();
  assert.deepEqual(await handle.listManagedRules({ wanTargets: [WAN] }), {
    portForwards: [PF],
    dmz: [],
    divergent: 0,
  });
  await handle.close();
  assert.deepEqual(await router.reconcile("port_forward", PF), { verified: true });
  assert.deepEqual(await router.reconcile("port_forward_remove", PF), { verified: false });

  const removed = await router.operate("port_forward_remove", PF);
  assert.equal(removed.verified, true);
  assert.deepEqual(removed.state.removal.snapshot, { ...PF, comment: PF_NAME, ruleId: null });
  assertClean(device, [MANUAL]);
  assert.equal(router.log.opened, router.log.closed, "nenhum terminal fica preso");
});

test("AR280: a mesma porta em UDP é outra regra", async () => {
  const device = createHuaweiDevice({ mappings: [pfRule()] });
  const udp = { ...PF, protocol: "udp" };
  assert.equal((await bench(device).operate("port_forward", udp)).verified, true);
  assert.deepEqual(device.running.map((rule) => rule.name).sort(), [
    PF_NAME,
    "corz-panel:pf:v1;GE0_0_4;udp;18080",
  ]);
});

test("AR280: DMZ entra com as exceções de gerência no mesmo commit e sobrevive à queda da sessão", async () => {
  const device = createHuaweiDevice({ mappings: [MANUAL] });
  const router = bench(device);
  const created = await router.operate("dmz", DMZ);
  assert.equal(created.verified, true);
  assertClean(device, [MANUAL, ...dmzRules()]);
  assert.deepEqual([device.commits, device.saves], [1, 1]);
  assert.equal(device.managementReachable(), true);
  assert.equal(router.log.opened, 2, "a conferência é feita em sessão nova");

  // Repetir a mesma DMZ não envia nada.
  const again = await router.operate("dmz", DMZ);
  assert.deepEqual([again.verified, again.executeResult.reused, device.commits], [true, true, 1]);

  // Porta específica convive com a DMZ.
  assert.equal((await router.operate("port_forward", PF)).verified, true);
  await assert.rejects(
    router.operate("dmz", { ...DMZ, internalIp: "192.168.112.50" }),
    fails("DMZ_CONFLICT", true),
  );

  const removed = await router.operate("dmz_remove", DMZ);
  assert.equal(removed.verified, true);
  assert.deepEqual(
    removed.state.removal.snapshot.managementExceptions.map(({ port }) => port).sort(),
    [22, 443, 80],
  );
  assert.equal(removed.executeResult.removedExceptionIds.length, 3);
  assertClean(device, [MANUAL, pfRule()]);
});

test("AR280: sem vaga para reconectar, a DMZ é recusada antes do envio em vez de ficar inconclusiva", async () => {
  const device = createHuaweiDevice();
  const router = bench(device);
  // Cada mudança prende uma vaga; a operação ocupa outra enquanto roda.
  for (let change = 0; change < MAX_USERS - 1; change += 1) {
    const type = change % 2 === 0 ? "dmz" : "dmz_remove";
    assert.equal((await router.operate(type, DMZ)).verified, true, `mudança ${change + 1}`);
    assert.equal(device.stuckUsers, change + 1);
  }
  const { commits } = device;
  await assert.rejects(router.operate("dmz_remove", DMZ), fails("DEVICE_BUSY", true));
  assert.equal(device.commits, commits);
  // Redirecionamento não derruba a sessão: funciona com uma vaga só.
  assert.equal((await router.operate("port_forward", PF)).verified, true);

  // Outros ocupam as vagas bem na hora de reconectar: espera uma abrir. Se nenhuma abre, a
  // mudança já foi enviada e o resultado não pode virar "nada foi feito".
  device.stuckUsers = 0;
  device.onCommit = () => {
    device.stuckUsers = MAX_USERS;
    setTimeout(() => (device.stuckUsers = 0), 200);
  };
  assert.equal((await router.operate("dmz_remove", DMZ)).verified, true);
  device.onCommit = () => (device.stuckUsers = MAX_USERS);
  await assert.rejects(router.operate("dmz", DMZ), fails("CONNECTION_ERROR", false));
});

test("AR280: DMZ também protege a porta de gerência cadastrada", async () => {
  const device = createHuaweiDevice();
  assert.equal((await bench(device, { port: 2222 }).operate("dmz", DMZ)).verified, true);
  assertClean(device, dmzRules([22, 80, 443, 2222]));
});

test("AR280: conflito e porta de gerência são recusados sem abrir edição", async () => {
  const range = mapping("faixa", { protocol: "tcp", port: 18000, end: 18100 });
  const allTcp = mapping("tudo-tcp", { protocol: "tcp" });
  const otherWan = mapping("outra-wan", { wan: "MultiGE0/0/1", protocol: "tcp", port: 18080 });
  const https = mapping("site", { protocol: "tcp", port: 443, internalPort: 443 });
  const upnp = [{ index: 1, "external-port": 18080, "internal-port": 1, protocol: "TCP", "internal-client": PC }];
  const cases = [
    ["MANAGEMENT_PORT", "port_forward", { ...PF, externalPort: 22 }],
    ["MANAGEMENT_PORT", "port_forward", { ...PF, externalPort: 80 }],
    ["MANAGEMENT_PORT", "port_forward", { ...PF, externalPort: 443 }],
    ["MANAGEMENT_PORT", "port_forward", { ...PF, externalPort: 2222 }, {}, { port: 2222 }],
    ["RULE_CONFLICT", "port_forward", PF, { mappings: [range] }],
    ["RULE_CONFLICT", "port_forward", PF, { mappings: [allTcp] }],
    ["RULE_CONFLICT", "port_forward", PF, { mappings: [pfRule({ ip: "192.168.112.9" })] }],
    ["RULE_CONFLICT", "port_forward", PF, { upnp }],
    ["DMZ_CONFLICT", "dmz", DMZ, { mappings: [...EXCEPTIONS, mapping("dmz-manual")] }],
    ["DMZ_CONFLICT", "dmz", DMZ, { mappings: [...EXCEPTIONS, mapping(DMZ_NAME, { ip: "192.168.112.9" })] }],
    ["DMZ_CONFLICT", "dmz", DMZ, { mappings: [https] }],
    ["DMZ_CONFLICT", "dmz", DMZ, { mappings: [allTcp] }],
    ["TOPOLOGY_MISMATCH", "port_forward", { ...PF, internalIp: "10.0.0.5" }],
    ["TOPOLOGY_MISMATCH", "port_forward", { ...PF, internalIp: ROUTER_LAN_IP }],
    ["TOPOLOGY_MISMATCH", "port_forward", { ...PF, wan: "MultiGE0/0/1" }],
    ["TOPOLOGY_MISMATCH", "port_forward", { ...PF, wan: undefined }],
  ];
  for (const [code, type, parameters, state = {}, options] of cases) {
    const device = createHuaweiDevice(state);
    const router = bench(device, options);
    const label = `${code} ${JSON.stringify(parameters)} ${JSON.stringify(state)}`;
    await assert.rejects(router.operate(type, parameters), fails(code, true), label);
    assert.equal(router.sent("edit-config"), 0, label);
    assertClean(device, state.mappings ?? []);
  }
  const free = createHuaweiDevice({ mappings: [otherWan] });
  assert.equal((await bench(free).operate("port_forward", PF)).verified, true, "outra WAN não conflita");
  const udp22 = { ...PF, protocol: "udp", externalPort: 22 };
  assert.equal((await bench(createHuaweiDevice()).operate("port_forward", udp22)).verified, true);
});

test("AR280: edição pendente de outra pessoa bloqueia; sobra do próprio painel é descartada", async () => {
  const foreignRule = createHuaweiDevice();
  foreignRule.candidate.push(MANUAL);
  const foreignOther = createHuaweiDevice();
  foreignOther.other.candidate = "b";
  for (const device of [foreignRule, foreignOther]) {
    const before = structuredClone(device.config("candidate"));
    const router = bench(device);
    await assert.rejects(router.operate("port_forward", PF), fails("PENDING_CHANGES", true));
    assert.equal(router.sent("discard"), 0);
    assert.deepEqual(device.config("candidate"), before, "a edição alheia fica como estava");
  }

  const leftover = createHuaweiDevice({ mappings: [MANUAL] });
  leftover.candidate.push(...dmzRules());
  assert.equal((await bench(leftover).operate("port_forward", PF)).verified, true);
  assertClean(leftover, [MANUAL, pfRule()]);
});

test("AR280: recusa do equipamento antes ou no commit não aplica nada e limpa a edição", async () => {
  const refusal = "   ^\r\nError: Wrong parameter found at '^' position.\r\n";
  const conflict =
    '{\r\n  "ietf-netconf:rpc-error": {\r\n    "error-message": "Nat server configuration is in conflict."\r\n  }\r\n}\r\n';
  const cases = [
    ["PRECONDITION_FAILED", "port_forward", PF, { "reverse-enable false": refusal }],
    ["PRECONDITION_FAILED", "port_forward", PF, { commit: refusal }],
    ["RULE_CONFLICT", "port_forward", PF, { commit: conflict }],
    ["DMZ_CONFLICT", "dmz", DMZ, { commit: conflict }],
  ];
  for (const [code, type, parameters, faults] of cases) {
    const device = createHuaweiDevice({ mappings: [MANUAL] });
    device.faults = faults;
    const label = `${code} ${Object.keys(faults)}`;
    await assert.rejects(bench(device).operate(type, parameters), fails(code, true), label);
    assertClean(device, [MANUAL]);
    assert.deepEqual([device.commits, device.saves], [0, 0], label);
  }
});

test("AR280: queda ou demora antes do commit é falha sem envio e a edição é desfeita", async () => {
  for (const [fault, code] of [
    ["hang", "TIMEOUT"],
    ["drop", "CONNECTION_ERROR"],
  ]) {
    const device = createHuaweiDevice({ mappings: [MANUAL] });
    device.faults = { "reverse-enable false": fault };
    await assert.rejects(
      bench(device).operate("port_forward", PF, { limitMs: 300 }),
      fails(code, true),
      fault,
    );
    assertClean(device, [MANUAL]);
  }
});

test("AR280: sem resposta do commit o resultado é desconhecido, e a reconciliação decide pela leitura", async () => {
  for (const [fault, applied, code] of [
    ["drop", false, "CONNECTION_ERROR"],
    ["hang", false, "TIMEOUT"],
    ["drop-after", true, "CONNECTION_ERROR"],
  ]) {
    const device = createHuaweiDevice();
    device.faults = { commit: fault };
    const router = bench(device);
    await assert.rejects(router.operate("port_forward", PF, { limitMs: 300 }), fails(code, false), fault);
    assert.equal(device.running.length, applied ? 1 : 0);
    // Só na ativa não basta: some no próximo reinício.
    assert.deepEqual(await router.reconcile("port_forward", PF), { verified: false }, fault);
    device.startup = structuredClone(device.running);
    assert.deepEqual(await router.reconcile("port_forward", PF), { verified: applied }, fault);
  }
});

test("AR280: DMZ que derruba a conexão antes da resposta do commit é conferida em sessão nova", async () => {
  for (const [type, before, after] of [
    ["dmz", [MANUAL], [MANUAL, ...dmzRules()]],
    ["dmz_remove", [MANUAL, ...dmzRules()], [MANUAL]],
  ]) {
    const applied = createHuaweiDevice({ mappings: before });
    applied.faults = { commit: "drop-after" };
    assert.equal((await bench(applied).operate(type, DMZ)).verified, true, type);
    assertClean(applied, after);

    // Caiu sem aplicar: continua desconhecido para o painel, mas a edição não fica para trás.
    const lost = createHuaweiDevice({ mappings: before });
    lost.faults = { commit: "drop" };
    await assert.rejects(bench(lost).operate(type, DMZ), fails("CONNECTION_ERROR", false), type);
    assertClean(lost, before);
  }
});

test("AR280: DMZ cuja conexão morre em silêncio (sem resposta e sem cair) é conferida em sessão nova", async () => {
  const run = async (type, before, setUp) => {
    const device = createHuaweiDevice({ mappings: before });
    setUp(device);
    return { device, result: await bench(device).operate(type, DMZ, { limitMs: 12000 }).catch((error) => error) };
  };
  await Promise.all(
    [
      ["dmz", [MANUAL], [MANUAL, ...dmzRules()]],
      ["dmz_remove", [MANUAL, ...dmzRules()], [MANUAL]],
    ].map(async ([type, before, after]) => {
      const [silent, saving, lost] = await Promise.all([
        run(type, before, (device) => (device.silentCommits = 1)),
        run(type, before, (device) => {
          device.onCommit = () => {
            device.faults = { save: "hang" };
            setTimeout(() => (device.faults = {}), 500);
          };
        }),
        run(type, before, (device) => (device.faults = { commit: "hang" })),
      ]);
      for (const { device, result } of [silent, saving]) {
        assert.equal(result.verified, true, `${type} ${result.message}`);
        assertClean(device, after);
        assert.equal(device.commits, 1, "a mudança nunca é reenviada");
      }
      // Não valeu: continua desconhecido para o painel, mas a edição não fica para trás.
      fails("TIMEOUT", false)(lost.result);
      assertClean(lost.device, before);
    }),
  );
});

test("AR280: repetir a DMZ que ficou ativa sem ser gravada só grava, e a já gravada não envia nada", async () => {
  // Servidor derrubado entre o `commit` e o `save`: a regra vale, mas some no próximo reinício.
  const device = createHuaweiDevice({ mappings: [MANUAL, ...dmzRules()] });
  device.startup = [structuredClone(MANUAL)];
  const router = bench(device);
  const first = await router.operate("dmz", DMZ);
  assert.deepEqual([first.verified, first.executeResult.reused], [true, true]);
  assert.deepEqual([device.commits, device.saves], [0, 1]);
  assertClean(device, [MANUAL, ...dmzRules()]);

  assert.equal((await router.operate("dmz", DMZ)).verified, true);
  assert.deepEqual([device.commits, device.saves], [0, 1]);
});

test("AR280: reconexão da DMZ que cai no login ou no meio da gravação é tentada de novo", async () => {
  const during = (type, before, onCommit) => {
    const device = createHuaweiDevice({ mappings: before });
    device.onCommit = () => onCommit(device);
    return { device, run: () => bench(device).operate(type, DMZ) };
  };
  for (const [type, before, after] of [
    ["dmz", [], dmzRules()],
    ["dmz_remove", dmzRules(), []],
  ]) {
    const login = during(type, before, (device) => (device.resetLogins = 2));
    assert.equal((await login.run()).verified, true, type);
    assertClean(login.device, after);

    const saving = during(type, before, (device) => {
      device.faults = { save: "drop" };
      setTimeout(() => (device.faults = {}), 200);
    });
    assert.equal((await saving.run()).verified, true, type);
    assertClean(saving.device, after);
  }
  const never = during("dmz", [], (device) => (device.resetLogins = 99));
  await assert.rejects(never.run(), fails("CONNECTION_ERROR", false));
  assert.equal(never.device.commits, 1, "só a conferência se repete, nunca o envio");
});

test("AR280: falha ao gravar a configuração não vira confirmação nem 'nada enviado'", async () => {
  const device = createHuaweiDevice();
  device.faults = { y: "Error: Failed to save the configuration.\r\n" };
  const router = bench(device);
  await assert.rejects(router.operate("port_forward", PF), fails("CONNECTION_ERROR", false));
  assert.deepEqual([device.running.length, device.startup.length], [1, 0]);
  assert.deepEqual(await router.reconcile("port_forward", PF), { verified: false });
});

test("AR280: regra mudada entre a leitura e o envio interrompe sem enviar", async () => {
  const device = createHuaweiDevice();
  const router = bench(device);
  await assert.rejects(
    router.operate("port_forward", PF, {
      beforeExecute() {
        device.running.push(MANUAL);
        device.candidate.push(MANUAL);
      },
    }),
    fails("PRECONDITION_FAILED", true),
  );
  assert.equal(router.sent("edit-config"), 0);
});

test("AR280: regra do painel alterada fora dele não é listada nem removida", async () => {
  const altered = pfRule({ ip: "192.168.112.9" });
  const device = createHuaweiDevice({ mappings: [altered, ...dmzRules(), MANUAL] });
  const router = bench(device);
  for (const [type, parameters] of [
    ["port_forward_remove", PF],
    ["port_forward_remove", { ...PF, externalPort: 7000 }],
    ["dmz_remove", { ...DMZ, internalIp: "192.168.112.9" }],
  ]) {
    await assert.rejects(router.operate(type, parameters), fails("RULE_NOT_FOUND", true));
  }
  assert.equal(router.sent("edit-config"), 0);

  device.running[0] = { ...pfRule(), "reverse-enable": true };
  const handle = await router.open();
  assert.deepEqual(await handle.listManagedRules({ wanTargets: [WAN] }), {
    portForwards: [],
    dmz: [DMZ],
    divergent: 1,
  });
  // WAN que saiu do cadastro: a DMZ vira divergência; as exceções dela não contam à parte.
  assert.equal((await handle.listManagedRules({ wanTargets: [] })).divergent, 2);
  await handle.close();
});

test("AR280: limpeza de conexões cobre mais de 1000, aceita conexões novas e não confirma sem efeito", async () => {
  for (const [count, calls] of [
    [0, 0],
    [3, 1],
    [2500, 3],
  ]) {
    const device = createHuaweiDevice({ sessions: sessions(count) });
    // O próprio painel e a LAN abrem conexões logo depois da limpeza.
    device.onReset = () => {
      if (device.sessions.length === 0) device.sessions = sessions(5, 90000);
    };
    const router = bench(device);
    const result = await router.operate("conntrack_clear");
    assert.deepEqual([result.verified, result.clearedCount], [true, count]);
    assert.equal(router.sent("reset-ipv4-session"), calls, `${count} conexões`);
    assert.equal(router.sent("edit-config"), 0);
    assert.deepEqual(await router.reconcile("conntrack_clear"), { verified: false });
  }

  // Visto na bancada: a contagem responde 0 e uma conexão nasce antes da leitura da lista.
  const late = createHuaweiDevice();
  late.onCount = () => (late.sessions = sessions(1));
  const lateRouter = bench(late);
  const cleared = await lateRouter.operate("conntrack_clear");
  assert.deepEqual([cleared.verified, cleared.clearedCount], [true, 1]);
  assert.equal(lateRouter.sent("reset-ipv4-session"), 1);

  const stuck = createHuaweiDevice({ sessions: sessions(3) });
  stuck.onReset = () => (stuck.sessions = sessions(3));
  assert.equal((await bench(stuck).operate("conntrack_clear")).verified, false);

  const dropped = createHuaweiDevice({ sessions: sessions(3) });
  dropped.faults = { "reset-ipv4-session": "drop" };
  assert.equal((await bench(dropped).operate("conntrack_clear")).verified, false);
});

test("AR280: limpeza sem resposta (DMZ ativa) é conferida em sessão nova, sem repetir o comando", async () => {
  const silent = (count) => {
    const device = createHuaweiDevice({ mappings: dmzRules(), sessions: sessions(count) });
    device.silentResets = 1;
    return { device, router: bench(device) };
  };
  const [few, many, stuck] = [silent(3), silent(1500), silent(3)];
  stuck.device.onReset = () => (stuck.device.sessions = sessions(3));
  const results = await Promise.all(
    [few, many, stuck].map(({ router }) => router.operate("conntrack_clear", {}, { limitMs: 9000 })),
  );
  assert.deepEqual(results.map((item) => item.verified), [true, true, false]);
  assert.deepEqual([few, many].map(({ router }) => router.sent("reset-ipv4-session")), [1, 2]);

  // Sem vaga para conferir, nem começa.
  few.device.stuckUsers = MAX_USERS - 1;
  await assert.rejects(few.router.operate("conntrack_clear"), fails("DEVICE_BUSY", true));
  assert.equal(few.router.sent("reset-ipv4-session"), 1);
});

test("AR280: ações só na versão aprovada, com modelo exato e topologia completa", async () => {
  assert.deepEqual(
    HUAWEI_APPROVED_FIRMWARES,
    ["V600R026C00SPC100B529"],
    "versão nova só entra depois do aceite pelo painel",
  );
  const adapter = createHuaweiAr280Adapter();
  const context = {
    managementHost: HOST,
    model: "AR280",
    observedModel: "AR280",
    firmware: HUAWEI_AR280_SUPPORTED_FIRMWARE,
  };
  const actions = (over) => adapter.supportedActions({ ...context, ...over });
  assert.deepEqual(actions({ observedState: TOPOLOGY }), ACTIONS);
  assert.deepEqual(actions({ observedState: TOPOLOGY, managementHost: "10.20.30.1" }), ACTIONS);
  for (const closed of [
    { model: "AR651" },
    { observedModel: "AR651" },
    { observedModel: null },
    { firmware: "V600R026C00SPC200B101" },
  ]) {
    assert.deepEqual(actions({ observedState: TOPOLOGY, ...closed }), [], JSON.stringify(closed));
  }
  for (const observedState of [null, { ...TOPOLOGY, incomplete: true }, { ...TOPOLOGY, wanTargets: [] }]) {
    assert.deepEqual(actions({ observedState }), ["conntrack_clear"]);
  }
  assert.deepEqual(actions({ availableActions: ["conntrack_clear", "dmz"] }), [
    "conntrack_clear",
    "dmz",
    "dmz_remove",
  ]);

  // Versão ainda sem aprovação: só no IP de bancada configurado.
  const candidate = createHuaweiAr280Adapter({ benchHost: HOST, approvedFirmwares: [] });
  const input = { ...context, observedState: TOPOLOGY };
  assert.deepEqual(candidate.supportedActions(input), ACTIONS);
  assert.deepEqual(candidate.supportedActions({ ...input, managementHost: "192.168.99.40" }), []);

  // Em produção, sem variável de bancada, vale a lista de aprovadas.
  const production = createAdapterRegistry({ config: { nodeEnv: "production" } }).resolve({
    brand: "huawei",
    model: "AR280",
    transport: "ssh",
  });
  assert.deepEqual(production.supportedActions(input), ACTIONS);
  assert.deepEqual(production.supportedActions({ ...input, firmware: "V600R026C00SPC200B101" }), []);

  const device = createHuaweiDevice();
  const router = bench(device, { benchHost: null, approvedFirmwares: [] });
  for (const type of ACTIONS) {
    await assert.rejects(router.operate(type, PF), (error) => error.status === 501 && error.preSend === true);
  }
  assert.ok(router.log.commands.every((command) => command.startsWith("display ")));
});

test("AR280: o terminal recusa comandos fora da lista e nomes que não são do painel", async () => {
  const device = createHuaweiDevice();
  const factory = createHuaweiSshFactory({ device });
  const session = await openMdcliSession({
    sshClientFactory: factory,
    host: HOST,
    port: 22,
    username: "corz",
    password: "secret",
    expectedFingerprint: FINGERPRINT,
    timeoutMs: 1000,
    writable: true,
  });
  for (const line of [
    "server-mapping name camera",
    'remove server-mapping[name="camera"]',
    "server-mapping name corz-panel:x\ncommit",
    'server-mapping name corz-panel:a"]',
    "rollback",
    "reboot",
    "save",
    "y",
    "display nat-server/server-mappings",
    "interface-name GE0/0/4 ?",
    "protocol icmp",
    "",
  ]) {
    await assert.rejects(session.run([line]), /lista de ações/, JSON.stringify(line));
  }
  assert.deepEqual(factory.log.commands, []);
  session.close();
});

test("AR280: sem terminal livre a operação falha antes do envio com motivo claro", async () => {
  const router = bench(createHuaweiDevice(), { sim: { busy: true } });
  await assert.rejects(router.open(), fails("DEVICE_BUSY", true));
});

test("AR280 pelo orquestrador: cria, lista, bloqueia conflito, desfaz e recupera queda no commit", async (t) => {
  const db = await createTestDatabase(t);
  const {
    rows: [user],
  } = await db.query(
    `INSERT INTO users(name,username,password_hash,role,created_at,status)
     VALUES('Admin','admin.huawei','hash','admin',now()::text,'active') RETURNING *`,
  );
  const {
    rows: [company],
  } = await db.query("INSERT INTO companies(name) VALUES('Empresa Huawei') RETURNING id");
  const {
    rows: [router],
  } = await db.query(
    `INSERT INTO routers(company_id,name,brand,model,management_host,management_port,transport,username,
       ssh_host_fingerprint,lan_networks,wan_targets)
     VALUES($1,'AR280','huawei','AR280',$2,22,'ssh','corz',$3,$4::jsonb,$5::jsonb) RETURNING id`,
    [company.id, HOST, FINGERPRINT, JSON.stringify(TOPOLOGY.lanNetworks), JSON.stringify(TOPOLOGY.wanTargets)],
  );
  const config = {
    nodeEnv: "production",
    routerCredentialKey: Buffer.alloc(32, 7).toString("base64"),
    routerManagementCidrs: ["192.168.99.0/24"],
  };
  await db.query("INSERT INTO router_credentials(router_id,ciphertext) VALUES($1,$2)", [
    router.id,
    createRouterVault(config.routerCredentialKey).seal("secret", router.id),
  ]);

  const device = createHuaweiDevice({ mappings: [MANUAL], sessions: sessions(4) });
  const { adapter } = bench(device);
  const routerService = createRouterService({ db, config, adapters: { "huawei:AR280:ssh": adapter } });
  const scope = { user, companyId: company.id, routerId: router.id };
  const tested = await routerService.testConnection(scope);
  assert.equal(tested.connectionStatus, "valid");
  assert.deepEqual(tested.availableActions, ACTIONS);

  const operations = createRouterOperations({ db, routerService });
  t.after(() => operations.close());
  let key = 0;
  const run = async (type, parameters) =>
    (await operations.execute({ ...scope, body: { type, parameters, idempotencyKey: `k${++key}` } })).operation;

  assert.equal((await run("port_forward", PF)).status, "confirmed");
  assert.equal((await run("dmz", DMZ)).status, "confirmed");
  const conflict = await run("port_forward", PF);
  assert.deepEqual([conflict.status, conflict.result.code], ["failed", "rule_conflict"]);
  const ssh = await run("port_forward", { ...PF, externalPort: 22 });
  assert.deepEqual([ssh.status, ssh.result.code], ["failed", "management_port"]);
  const listed = await operations.listManagedRules(scope);
  assert.equal(listed.portForwards.length, 1);
  assert.equal(listed.dmz.length, 1);
  assert.equal((await run("dmz_remove", DMZ)).status, "confirmed");
  assert.equal((await run("port_forward_remove", PF)).status, "confirmed");
  assert.equal((await run("conntrack_clear", {})).result.clearedCount, 4);
  assertClean(device, [MANUAL]);

  device.faults = { commit: "drop-after" };
  const unknown = await run("port_forward", PF);
  assert.equal(unknown.status, "inconclusive");
});
