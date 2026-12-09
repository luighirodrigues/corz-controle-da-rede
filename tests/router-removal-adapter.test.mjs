import test from "node:test";
import assert from "node:assert/strict";
import { createMikrotikOperations } from "../server/routers/adapters/mikrotik-routeros-operations.mjs";
import { createMikrotikRouterOsAdapter as createRealMikrotikRouterOsAdapter } from "../server/routers/adapters/mikrotik-routeros.mjs";
import { createHuaweiAr280Adapter } from "../server/routers/adapters/huawei-ar280.mjs";
import { createRouterService } from "../server/routers/service.mjs";
import {
  buildConfirmedResult,
  sanitizeRemovedRuleSnapshot,
  validateOperationPayload,
} from "../server/routers/operation-validation.mjs";
import {
  BENCH_TOPOLOGY,
  MANAGEMENT_HOST,
  MASQUERADE_RULE,
  createNatSim,
  managedDmzRule,
  managedMgmtExcludeRule,
  managedPortForwardRule,
} from "./mikrotik-nat-sim.mjs";

// Os testes de bancada simulam um perfil ainda sem aprovação (approvedProfiles: []).
// A liberação do perfil aprovado em produção tem testes próprios, com o adaptador real.
const createMikrotikRouterOsAdapter = (options = {}) =>
  createRealMikrotikRouterOsAdapter({ approvedProfiles: [], ...options });

const LAN = ["10.10.10.0/24"];
const PF = Object.freeze({
  protocol: "tcp",
  externalPort: 18080,
  internalIp: "10.10.10.253",
  internalPort: 8080,
  wan: "ether2",
});
const DMZ = Object.freeze({ internalIp: "10.10.10.253", wan: "ether2" });

const THIRD_PARTY_RULE = Object.freeze({
  ".id": "*D1",
  chain: "dstnat",
  action: "dst-nat",
  protocol: "tcp",
  "in-interface": "ether2",
  "dst-port": "80",
  "to-addresses": "10.10.10.9",
  "to-ports": "80",
  disabled: "false",
  invalid: "false",
  comment: "terceiro web",
});

function makeOps(sim, extra = {}) {
  return createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    managementHost: MANAGEMENT_HOST,
    managementPort: 443,
    timeoutMs: 2000,
    ...extra,
  });
}

const context = (wanTargets = BENCH_TOPOLOGY.wanTargets) => ({
  lanNetworks: [...LAN],
  wanTargets: [...wanTargets],
});

const pfRemove = (parameters = PF) => ({
  type: "port_forward_remove",
  wan: parameters.wan,
  ...context(),
  parameters,
});
const dmzRemove = (parameters = DMZ) => ({
  type: "dmz_remove",
  wan: parameters.wan,
  ...context(),
  parameters,
});

async function expectNoWrites(sim, run, matcher) {
  await assert.rejects(run, matcher);
  assert.deepEqual(sim.writes(), [], "nenhuma escrita pode sair antes da confirmação da regra");
}

// ---------------------------------------------------------------------------
// Validação dos novos tipos
// ---------------------------------------------------------------------------

test("validação: port_forward_remove e dmz_remove exigem parâmetros exatos e a WAN", () => {
  const ok = validateOperationPayload({
    type: "port_forward_remove",
    parameters: { protocol: "TCP", externalPort: "18080", internalIp: "10.10.10.253", internalPort: 8080, wan: " ether2 " },
    idempotencyKey: " chave-1 ",
  });
  assert.deepEqual(ok, {
    type: "port_forward_remove",
    parameters: { protocol: "tcp", externalPort: 18080, internalIp: "10.10.10.253", internalPort: 8080, wan: "ether2" },
    idempotencyKey: "chave-1",
  });

  const okDmz = validateOperationPayload({
    type: "dmz_remove",
    parameters: { internalIp: "10.10.10.253", wan: "ether2" },
    idempotencyKey: "chave-2",
  });
  assert.deepEqual(okDmz.parameters, { internalIp: "10.10.10.253", wan: "ether2" });

  const bad = (type, parameters) =>
    assert.throws(
      () => validateOperationPayload({ type, parameters, idempotencyKey: "k" }),
      (error) => error.status === 400,
    );
  // A WAN identifica a regra e não é inferida na remoção.
  bad("port_forward_remove", { protocol: "tcp", externalPort: 80, internalIp: "10.10.10.2", internalPort: 80 });
  bad("dmz_remove", { internalIp: "10.10.10.253" });
  // Campos extras, protocolo inválido, porta fora da faixa e IP proibido.
  bad("port_forward_remove", { ...PF, extra: 1 });
  bad("port_forward_remove", { ...PF, protocol: "icmp" });
  bad("port_forward_remove", { ...PF, externalPort: 70000 });
  bad("port_forward_remove", { ...PF, internalIp: "127.0.0.1" });
  bad("dmz_remove", { ...DMZ, extra: true });
  bad("dmz_remove", { internalIp: "169.254.1.1", wan: "ether2" });
  bad("dmz_remove", "ether2");
  // Os tipos antigos continuam com a WAN opcional.
  assert.equal(
    validateOperationPayload({
      type: "dmz",
      parameters: { internalIp: "10.10.10.253" },
      idempotencyKey: "k",
    }).parameters.wan,
    undefined,
  );
});

test("snapshot de remoção só guarda campos conhecidos e coerentes", () => {
  const pf = sanitizeRemovedRuleSnapshot("port_forward_remove", {
    wan: "ether2",
    protocol: "tcp",
    externalPort: 18080,
    internalIp: "10.10.10.253",
    internalPort: 8080,
    comment: "corz-panel:pf:v1;x",
    ruleId: "*A1",
    intruso: "não deve passar",
  });
  assert.deepEqual(Object.keys(pf).sort(), [
    "comment",
    "externalPort",
    "internalIp",
    "internalPort",
    "kind",
    "protocol",
    "ruleId",
    "wan",
  ]);
  assert.equal(sanitizeRemovedRuleSnapshot("port_forward_remove", { ...pf, protocol: "icmp" }), null);
  assert.equal(sanitizeRemovedRuleSnapshot("port_forward_remove", null), null);
  assert.equal(sanitizeRemovedRuleSnapshot("conntrack_clear", pf), null);

  const dmz = sanitizeRemovedRuleSnapshot("dmz_remove", {
    wan: "ether2",
    internalIp: "10.10.10.253",
    comment: "corz-panel:dmz:v1;x",
    ruleId: "*B1",
    managementExceptions: [{ port: 443, comment: "corz-panel:dmz-mgmt-exclude:v1;x", ruleId: "*C1" }, { port: 0, comment: "x" }],
  });
  assert.equal(dmz.kind, "dmz");
  assert.deepEqual(dmz.managementExceptions, [
    { port: 443, comment: "corz-panel:dmz-mgmt-exclude:v1;x", ruleId: "*C1" },
  ]);

  assert.equal(
    buildConfirmedResult({ type: "port_forward_remove", parameters: PF, wan: "ether2", executeResult: {} }).message,
    "Redirecionamento de porta removido e verificado.",
  );
  const dmzResult = buildConfirmedResult({
    type: "dmz_remove",
    parameters: DMZ,
    wan: "ether2",
    executeResult: { removedExceptionIds: ["*C1"] },
  });
  assert.equal(dmzResult.message, "DMZ desativada e verificada.");
  assert.equal(dmzResult.removedManagementExceptions, 1);
});

// ---------------------------------------------------------------------------
// Remoção do redirecionamento no simulador
// ---------------------------------------------------------------------------

test("remover redirecionamento criado pelo painel: apaga só a regra exata e confirma por leitura", async () => {
  const sim = createNatSim({ natRules: [MASQUERADE_RULE, THIRD_PARTY_RULE] });

  // Cria pelo próprio fluxo do painel para garantir que o formato criado é o formato removido.
  const creator = makeOps(sim);
  const createReq = { type: "port_forward", wan: "ether2", ...context(), parameters: PF };
  await creator.readState(createReq);
  const created = await creator.execute({ type: "port_forward", wan: "ether2", parameters: PF });
  assert.equal((await creator.verify({ ...createReq, executeResult: created })).verified, true);
  const manualCopy = {
    ...sim.state.natRules.find((r) => r[".id"] === created.ruleId),
    ".id": "*E9",
    comment: "cópia manual idêntica, sem a marca do painel",
  };
  sim.state.natRules.push(manualCopy);

  const ops = makeOps(sim);
  const state = await ops.readState(pfRemove());
  assert.deepEqual(state.lanNetworks, LAN);
  assert.equal(state.removal.snapshot.ruleId, created.ruleId);
  assert.equal(state.removal.snapshot.externalPort, 18080);
  assert.match(state.removal.snapshot.comment, /^corz-panel:pf:v1;/);
  assert.deepEqual(sim.deletes(), [], "a leitura nunca escreve");

  const writesBefore = sim.writes().length;
  const executed = await ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF });
  assert.equal(executed.applied, true);
  assert.equal(executed.ruleId, created.ruleId);
  assert.equal(sim.writes().length, writesBefore + 1);
  const lastCalls = sim.calls.slice(-2);
  assert.equal(lastCalls[0].method, "GET", "a regra é relida imediatamente antes do DELETE");
  assert.equal(lastCalls[1].method, "DELETE");

  const verified = await ops.verify({ ...pfRemove(), executeResult: executed });
  assert.equal(verified.verified, true);
  const remainingIds = sim.state.natRules.map((r) => r[".id"]);
  assert.deepEqual(remainingIds, ["*10", "*D1", "*E9"], "regra de terceiros e cópia manual ficam intactas");
});

test("regra inexistente falha antes do envio, sem nenhuma escrita", async () => {
  const sim = createNatSim({ natRules: [MASQUERADE_RULE, THIRD_PARTY_RULE] });
  const ops = makeOps(sim);
  await expectNoWrites(
    sim,
    () => ops.readState(pfRemove()),
    (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
  );
  await expectNoWrites(
    sim,
    () => ops.readState(dmzRemove()),
    (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
  );
  // Sem leitura prévia positiva não existe execução.
  await expectNoWrites(
    sim,
    () => ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF }),
    (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
  );
  await expectNoWrites(
    sim,
    () => ops.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ }),
    (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
  );
});

test("regra que some entre a leitura e o envio não gera DELETE", async () => {
  const sim = createNatSim({ natRules: [MASQUERADE_RULE, managedPortForwardRule()] });
  const ops = makeOps(sim);
  await ops.readState(pfRemove());
  sim.state.natRules = sim.state.natRules.filter((r) => r[".id"] !== "*A1");
  await expectNoWrites(
    sim,
    () => ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF }),
    (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
  );
});

test(".id trocado entre a leitura e o DELETE: remove a regra certa e preserva a que herdou o .id", async () => {
  const sim = createNatSim({ natRules: [MASQUERADE_RULE, managedPortForwardRule({ id: "*A1" })] });
  const ops = makeOps(sim);
  const state = await ops.readState(pfRemove());
  assert.equal(state.removal.snapshot.ruleId, "*A1");

  // O RouterOS renumerou: a regra do painel agora é *FF e outra regra ocupa o *A1.
  sim.state.natRules.find((r) => r[".id"] === "*A1")[".id"] = "*FF";
  sim.state.natRules.push({ ...THIRD_PARTY_RULE, ".id": "*A1", comment: "herdou o id antigo" });

  const executed = await ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF });
  assert.equal(executed.ruleId, "*FF");
  assert.deepEqual(sim.deletes().map((c) => c.path), ["/ip/firewall/nat/*FF"]);
  assert.deepEqual(
    sim.state.natRules.map((r) => r[".id"]),
    ["*10", "*A1"],
  );
  assert.equal((await ops.verify({ ...pfRemove(), executeResult: executed })).verified, true);
});

test("ACK do DELETE sem efeito: a verificação não confirma", async () => {
  const sim = createNatSim({
    natRules: [MASQUERADE_RULE, managedPortForwardRule()],
    ackNoEffectOnNatDelete: true,
  });
  const ops = makeOps(sim);
  await ops.readState(pfRemove());
  const executed = await ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF });
  assert.equal(executed.applied, true);
  const verified = await ops.verify({ ...pfRemove(), executeResult: executed });
  assert.equal(verified.verified, false);
  assert.equal(sim.state.natRules.length, 2, "a regra continua no equipamento");
});

test("regra manual idêntica, sem a marca do painel ou com campos divergentes, nunca é removida", async () => {
  const exact = managedPortForwardRule();
  const { comment: _ignored, ...withoutComment } = exact;
  const scenarios = {
    "campos idênticos sem comentário": withoutComment,
    "comentário de outro prefixo": { ...exact, comment: "manual: pf 18080" },
    "marca do painel com porta interna alterada": { ...exact, "to-ports": "9090" },
    "marca do painel com destino alterado": { ...exact, "to-addresses": "10.10.10.99" },
    "marca do painel com WAN diferente da marca": { ...exact, "in-interface": "ether3" },
    "marca do painel com ação diferente": { ...exact, action: "redirect" },
    "marca do painel em regra desativada": { ...exact, disabled: "true" },
    "marca do painel em regra inválida": { ...exact, invalid: "true" },
    "marca do painel com campo extra de filtro": { ...exact, "src-address": "1.2.3.4" },
  };
  for (const [name, rule] of Object.entries(scenarios)) {
    const sim = createNatSim({ natRules: [MASQUERADE_RULE, rule] });
    const ops = makeOps(sim);
    await expectNoWrites(
      sim,
      () => ops.readState(pfRemove()),
      (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
    ).catch((error) => {
      error.message = `${name}: ${error.message}`;
      throw error;
    });
  }

  // Com a regra do painel e uma cópia manual lado a lado, só a do painel sai.
  const copy = { ...withoutComment, ".id": "*E9" };
  const sim = createNatSim({ natRules: [copy, exact] });
  const ops = makeOps(sim);
  await ops.readState(pfRemove());
  await ops.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF });
  assert.deepEqual(sim.state.natRules.map((r) => r[".id"]), ["*E9"]);
});

test("duas regras com a mesma marca exata: ambiguidade falha antes do envio", async () => {
  const sim = createNatSim({
    natRules: [managedPortForwardRule({ id: "*A1" }), managedPortForwardRule({ id: "*A2" })],
  });
  const ops = makeOps(sim);
  await expectNoWrites(
    sim,
    () => ops.readState(pfRemove()),
    (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
  );
});

test("a leitura de remoção exige topologia coerente com o cadastro", async () => {
  const sim = createNatSim({ natRules: [managedPortForwardRule()], topology: { lanNetworks: ["172.16.0.0/24"], wanTargets: ["ether2"] } });
  const ops = makeOps(sim);
  await expectNoWrites(
    sim,
    () => ops.readState(pfRemove()),
    (error) => error.code === "TOPOLOGY_MISMATCH" && error.preSend === true,
  );
  const otherWan = createNatSim({ natRules: [managedPortForwardRule()] });
  await expectNoWrites(
    otherWan,
    () => makeOps(otherWan).readState(pfRemove({ ...PF, wan: "ether9" })),
    (error) => error.code === "TOPOLOGY_MISMATCH" && error.preSend === true,
  );
});

// ---------------------------------------------------------------------------
// Desativar DMZ
// ---------------------------------------------------------------------------

test("desativar DMZ criada pelo painel: a DMZ sai antes da exceção da porta de gerência", async () => {
  const events = [];
  const sim = createNatSim({
    natRules: [MASQUERADE_RULE, THIRD_PARTY_RULE],
    onRequest: ({ method, path, state }) => {
      if (method === "DELETE") {
        events.push({
          path,
          dmzPresent: state.natRules.some((r) => String(r.comment).startsWith("corz-panel:dmz:v1")),
          exceptionPresent: state.natRules.some((r) => String(r.comment).startsWith("corz-panel:dmz-mgmt-exclude")),
        });
      }
    },
  });

  // Cria com o fluxo do painel: exceção da porta 443 antes da DMZ.
  const creator = makeOps(sim);
  const createReq = { type: "dmz", wan: "ether2", ...context(), parameters: DMZ };
  await creator.readState(createReq);
  const created = await creator.execute({ type: "dmz", wan: "ether2", parameters: DMZ });
  assert.equal((await creator.verify({ ...createReq, executeResult: created })).verified, true);
  assert.equal(created.excludeRuleIds.length, 1);
  const pfRuleId = (() => {
    sim.state.natRules.splice(0, 0, managedPortForwardRule({ id: "*A7", externalPort: 18081 }));
    return "*A7";
  })();

  const ops = makeOps(sim);
  const state = await ops.readState(dmzRemove());
  assert.equal(state.removal.snapshot.ruleId, created.ruleId);
  assert.deepEqual(
    state.removal.snapshot.managementExceptions.map((e) => ({ port: e.port, ruleId: e.ruleId })),
    [{ port: 443, ruleId: created.excludeRuleIds[0] }],
  );

  const executed = await ops.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ });
  assert.equal(executed.ruleId, created.ruleId);
  assert.deepEqual(executed.removedExceptionIds, created.excludeRuleIds);
  assert.equal(executed.exceptionsKept, false);

  assert.equal(events.length, 2);
  assert.deepEqual(events[0], {
    path: `/ip/firewall/nat/${created.ruleId}`,
    dmzPresent: true,
    exceptionPresent: true, // a exceção ainda protege a gerência enquanto a DMZ existe
  });
  assert.deepEqual(events[1], {
    path: `/ip/firewall/nat/${created.excludeRuleIds[0]}`,
    dmzPresent: false, // a DMZ já saiu quando a exceção é apagada
    exceptionPresent: true,
  });

  assert.equal((await ops.verify({ ...dmzRemove(), executeResult: executed })).verified, true);
  assert.deepEqual(
    sim.state.natRules.map((r) => r[".id"]).sort(),
    ["*10", pfRuleId, "*D1"].sort(),
    "masquerade, redirecionamento e regra de terceiros ficam intactos",
  );
});

test("DMZ com exceção por !host de gerência (WAN por interface) também é encontrada e removida", async () => {
  const topology = { ...BENCH_TOPOLOGY, wanAddresses: ["203.0.113.5"] };
  const dmz = managedDmzRule({ overrides: { "dst-address": `!${MANAGEMENT_HOST}` } });
  const sim = createNatSim({ natRules: [MASQUERADE_RULE, dmz], topology });
  const ops = makeOps(sim);
  await ops.readState(dmzRemove());
  const executed = await ops.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ });
  assert.deepEqual(executed.removedExceptionIds, []);
  assert.equal((await ops.verify({ ...dmzRemove(), executeResult: executed })).verified, true);
  assert.deepEqual(sim.state.natRules.map((r) => r[".id"]), ["*10"]);

  // `!` outro host que não o de gerência não é a DMZ do painel.
  const foreign = createNatSim({
    natRules: [managedDmzRule({ overrides: { "dst-address": "!198.51.100.7" } })],
    topology,
  });
  await expectNoWrites(
    foreign,
    () => makeOps(foreign).readState(dmzRemove()),
    (error) => error.code === "RULE_NOT_FOUND",
  );
});

test("DMZ: regra alterada, marca em regra não-DMZ ou outra DMZ na mesma WAN nunca viram remoção", async () => {
  // DMZ do painel com destino alterado depois de criada.
  const changed = createNatSim({ natRules: [managedDmzRule({ overrides: { "to-addresses": "10.10.10.99" } })] });
  await expectNoWrites(
    changed,
    () => makeOps(changed).readState(dmzRemove()),
    (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
  );

  // DMZ idêntica sem marca do painel.
  const { comment: _c, ...unmarked } = managedDmzRule();
  const manual = createNatSim({ natRules: [unmarked, managedMgmtExcludeRule()] });
  await expectNoWrites(
    manual,
    () => makeOps(manual).readState(dmzRemove()),
    (error) => error.code === "RULE_NOT_FOUND" && error.preSend === true,
  );

  // Outra DMZ ativa na mesma WAN: a exceção continuaria necessária.
  const other = createNatSim({
    natRules: [
      managedMgmtExcludeRule(),
      managedDmzRule(),
      { ...managedDmzRule({ id: "*B9", internalIp: "10.10.10.77" }), comment: "DMZ manual" },
    ],
  });
  await expectNoWrites(
    other,
    () => makeOps(other).readState(dmzRemove()),
    (error) => error.code === "DMZ_CONFLICT" && error.preSend === true,
  );
});

test("exceções de gerência de outra WAN, adulteradas ou de terceiros não são removidas junto com a DMZ", async () => {
  const topology = { lanNetworks: LAN, wanTargets: ["ether2", "ether3"] };
  const tampered = managedMgmtExcludeRule({ id: "*C7", port: 8443, overrides: { "to-addresses": "10.10.10.5" } });
  const manualExclude = { ...managedMgmtExcludeRule({ id: "*C8", port: 22 }), comment: "liberar ssh" };
  const sim = createNatSim({
    natRules: [
      managedMgmtExcludeRule({ id: "*C1", wan: "ether3" }),
      managedDmzRule({ id: "*B3", wan: "ether3" }),
      tampered,
      manualExclude,
      managedMgmtExcludeRule({ id: "*C1", wan: "ether2" }),
      managedDmzRule({ id: "*B1" }),
    ],
    topology,
  });
  // `.id` repetido não existe de verdade; corrige para manter as duas exceções distintas.
  sim.state.natRules[0][".id"] = "*C2";

  const ops = makeOps(sim);
  await ops.readState({ ...dmzRemove(), wanTargets: ["ether2", "ether3"] });
  const executed = await ops.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ });
  assert.deepEqual(executed.removedExceptionIds, ["*C1"]);
  assert.deepEqual(
    sim.state.natRules.map((r) => r[".id"]).sort(),
    ["*B3", "*C2", "*C7", "*C8"].sort(),
  );
});

test("queda no meio da remoção da DMZ: a ordem garante que nunca sobra DMZ sem a exceção", async () => {
  const rules = () => [MASQUERADE_RULE, managedMgmtExcludeRule(), managedDmzRule()];

  // Falha ao apagar a exceção: a DMZ já saiu e a exceção (inofensiva) fica.
  let deleteCount = 0;
  const failOnException = createNatSim({
    natRules: rules(),
    onRequest: ({ method }) => {
      if (method !== "DELETE") return undefined;
      deleteCount += 1;
      if (deleteCount === 2) throw Object.assign(new Error("reset"), { code: "ECONNRESET" });
      return undefined;
    },
  });
  const ops1 = makeOps(failOnException);
  await ops1.readState(dmzRemove());
  await assert.rejects(
    () => ops1.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ }),
    (error) => error.preSend === false,
  );
  const left = failOnException.state.natRules.map((r) => String(r.comment ?? ""));
  assert.equal(left.some((c) => c.startsWith("corz-panel:dmz:v1")), false);
  assert.equal(left.some((c) => c.startsWith("corz-panel:dmz-mgmt-exclude")), true);

  // Falha ao apagar a DMZ: nada mais é apagado, a exceção continua protegendo a gerência.
  const failOnDmz = createNatSim({
    natRules: rules(),
    onRequest: ({ method }) => {
      if (method === "DELETE") throw Object.assign(new Error("reset"), { code: "ECONNRESET" });
      return undefined;
    },
  });
  const ops2 = makeOps(failOnDmz);
  await ops2.readState(dmzRemove());
  await assert.rejects(
    () => ops2.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ }),
    (error) => error.preSend === false,
  );
  assert.equal(failOnDmz.state.natRules.length, 3);
  assert.equal(failOnDmz.deletes().length, 1, "só a DMZ foi tentada; a exceção não é tocada");
});

test("outra DMZ surgida depois de remover a DMZ preserva a exceção da porta de gerência", async () => {
  let injected = false;
  const sim = createNatSim({
    natRules: [managedMgmtExcludeRule(), managedDmzRule()],
    onRequest: ({ method, state }) => {
      if (method === "GET" && injected === false && state.natRules.every((r) => !String(r.comment).startsWith("corz-panel:dmz:v1"))) {
        injected = true;
        state.natRules.push({
          ".id": "*B8",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether2",
          "to-addresses": "10.10.10.77",
          disabled: "false",
          invalid: "false",
          comment: "DMZ criada por outra pessoa",
        });
      }
      return undefined;
    },
  });
  const ops = makeOps(sim);
  await ops.readState(dmzRemove());
  const executed = await ops.execute({ type: "dmz_remove", wan: "ether2", parameters: DMZ });
  assert.equal(executed.exceptionsKept, true);
  assert.deepEqual(executed.removedExceptionIds, []);
  assert.equal(
    sim.state.natRules.some((r) => String(r.comment).startsWith("corz-panel:dmz-mgmt-exclude")),
    true,
  );
  // Sem remover a exceção, a verificação positiva não confirma o estado final.
  assert.equal((await ops.verify({ ...dmzRemove(), executeResult: executed })).verified, false);
});

// ---------------------------------------------------------------------------
// Listagem
// ---------------------------------------------------------------------------

test("listagem: só regras do painel, de todas as WAN cadastradas, sem escrita e sem .id", async () => {
  const { comment: _c, ...unmarkedPf } = managedPortForwardRule({ id: "*A5" });
  const sim = createNatSim({
    natRules: [
      MASQUERADE_RULE,
      THIRD_PARTY_RULE,
      managedPortForwardRule({ id: "*A1", externalPort: 18080 }),
      managedPortForwardRule({ id: "*A2", wan: "ether3", protocol: "udp", externalPort: 19000, internalPort: 9000 }),
      managedPortForwardRule({ id: "*A3", wan: "ether2", externalPort: 17000, internalPort: 7000 }),
      managedMgmtExcludeRule({ id: "*C1" }),
      managedDmzRule({ id: "*B1" }),
      unmarkedPf, // idêntica, sem marca: não aparece nem conta como divergente
      managedPortForwardRule({ id: "*A6", externalPort: 18090, overrides: { "to-ports": "1" } }), // alterada
      managedPortForwardRule({ id: "*A7", wan: "ether7", externalPort: 18091 }), // WAN não cadastrada
    ],
    topology: { lanNetworks: LAN, wanTargets: ["ether2", "ether3"] },
  });
  const ops = makeOps(sim);
  const listed = await ops.listManagedRules({ wanTargets: ["ether3", "ether2"] });
  assert.deepEqual(listed.portForwards, [
    { protocol: "tcp", externalPort: 17000, internalIp: "10.10.10.253", internalPort: 7000, wan: "ether2" },
    { protocol: "tcp", externalPort: 18080, internalIp: "10.10.10.253", internalPort: 8080, wan: "ether2" },
    { protocol: "udp", externalPort: 19000, internalIp: "10.10.10.253", internalPort: 9000, wan: "ether3" },
  ]);
  assert.deepEqual(listed.dmz, [{ internalIp: "10.10.10.253", wan: "ether2" }]);
  assert.equal(listed.divergent, 2);
  assert.doesNotMatch(JSON.stringify(listed), /\*A|\*B|\*C/);
  assert.deepEqual(sim.writes(), []);

  const onlyEther3 = await ops.listManagedRules({ wanTargets: ["ether3"] });
  assert.equal(onlyEther3.portForwards.length, 1);
  assert.equal(onlyEther3.dmz.length, 0);

  await assert.rejects(() => ops.listManagedRules({ wanTargets: [] }), (error) => error.preSend === true);
  await assert.rejects(() => ops.listManagedRules({}), (error) => error.preSend === true);
});

test("listagem trata tabela inválida e timeout sem vazar texto bruto", async () => {
  const invalid = createNatSim({ onRequest: ({ method, path }) => (method === "GET" && path === "/ip/firewall/nat" ? { nao: "é lista" } : undefined) });
  await assert.rejects(
    () => makeOps(invalid).listManagedRules({ wanTargets: ["ether2"] }),
    (error) => error.code === "PRECONDITION_FAILED",
  );
  const failing = createNatSim({
    onRequest: ({ method }) => {
      if (method === "GET") throw Object.assign(new Error("senha=segredo no corpo do erro"), { code: "ECONNREFUSED" });
      return undefined;
    },
  });
  await assert.rejects(
    () => makeOps(failing).listManagedRules({ wanTargets: ["ether2"] }),
    (error) => error.code === "NO_ROUTE" && !/segredo/.test(error.message),
  );
});

// ---------------------------------------------------------------------------
// Verificação na reconciliação
// ---------------------------------------------------------------------------

test("verify(reconcile) confirma remoção só com a ausência comprovada por leitura", async () => {
  const absent = createNatSim({ natRules: [MASQUERADE_RULE] });
  assert.equal((await makeOps(absent).verify({ ...pfRemove(), reconcile: true })).verified, true);
  assert.equal((await makeOps(absent).verify({ ...dmzRemove(), reconcile: true })).verified, true);
  assert.deepEqual(absent.writes(), []);

  const present = createNatSim({ natRules: [managedPortForwardRule(), managedDmzRule(), managedMgmtExcludeRule()] });
  assert.equal((await makeOps(present).verify({ ...pfRemove(), reconcile: true })).verified, false);
  assert.equal((await makeOps(present).verify({ ...dmzRemove(), reconcile: true })).verified, false);

  // DMZ já removida mas exceção ainda presente (queda no meio): não confirma.
  const halfway = createNatSim({ natRules: [managedMgmtExcludeRule()] });
  assert.equal((await makeOps(halfway).verify({ ...dmzRemove(), reconcile: true })).verified, false);

  // Regra com a marca mas campos alterados também conta como "ainda presente".
  const edited = createNatSim({ natRules: [managedPortForwardRule({ overrides: { "to-ports": "1" } })] });
  assert.equal((await makeOps(edited).verify({ ...pfRemove(), reconcile: true })).verified, false);

  // Erro de leitura não vira confirmação.
  const broken = createNatSim({
    onRequest: ({ method, path }) => {
      if (method === "GET" && path === "/ip/firewall/nat") throw Object.assign(new Error("x"), { code: "ECONNRESET" });
      return undefined;
    },
  });
  await assert.rejects(() => makeOps(broken).verify({ ...pfRemove(), reconcile: true }));
});

// ---------------------------------------------------------------------------
// Publicação (supportedActions) e handle do adaptador
// ---------------------------------------------------------------------------

const BENCH_CONTEXT = Object.freeze({
  managementHost: MANAGEMENT_HOST,
  model: "RB750Gr3",
  observedModel: "RB750Gr3",
  firmware: "7.24.7 (long-term)",
});
const FULL_TOPOLOGY = Object.freeze({ lanNetworks: ["10.10.10.0/24"], wanTargets: ["ether2"] });
const ALL_ACTIONS = ["conntrack_clear", "port_forward", "dmz", "port_forward_remove", "dmz_remove"];

test("supportedActions publica o desfazer exatamente quando a criação correspondente é publicada", () => {
  const nat = createMikrotikRouterOsAdapter({ benchHost: MANAGEMENT_HOST });
  assert.deepEqual(nat.supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY }), ALL_ACTIONS);

  // Topologia incompleta ou ausente: nada de NAT, nada de desfazer.
  for (const observedState of [null, { lanNetworks: [], wanTargets: ["ether2"] }, { lanNetworks: LAN, wanTargets: [] }]) {
    assert.deepEqual(nat.supportedActions({ ...BENCH_CONTEXT, observedState }), ["conntrack_clear"]);
  }
  // Perfil, firmware ou IP fora da bancada: nada.
  assert.deepEqual(nat.supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY, observedModel: "hEX" }), []);
  assert.deepEqual(nat.supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY, firmware: "7.24.6 (long-term)" }), []);
  assert.deepEqual(nat.supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY, managementHost: "192.168.99.99" }), []);

  // Bancada só de conntrack não publica NAT nem o desfazer.
  const conntrackOnly = createMikrotikRouterOsAdapter({ conntrackBenchHost: MANAGEMENT_HOST });
  assert.deepEqual(conntrackOnly.supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY }), ["conntrack_clear"]);
  assert.deepEqual(
    conntrackOnly.supportedActions({ ...BENCH_CONTEXT, connectionStatus: "valid", availableActions: ALL_ACTIONS }),
    ["conntrack_clear"],
  );

  // Produção sem liberação: fechado.
  assert.deepEqual(createMikrotikRouterOsAdapter().supportedActions({ ...BENCH_CONTEXT, observedState: FULL_TOPOLOGY }), []);

  // Linhas persistidas antes do desfazer existir herdam a publicação da criação; o desfazer
  // persistido sozinho, sem a criação, não publica nada.
  const persisted = (availableActions) =>
    nat.supportedActions({ ...BENCH_CONTEXT, connectionStatus: "valid", availableActions });
  assert.deepEqual(persisted(["conntrack_clear", "port_forward", "dmz"]), ALL_ACTIONS);
  assert.deepEqual(persisted(["conntrack_clear", "dmz"]), ["conntrack_clear", "dmz", "dmz_remove"]);
  assert.deepEqual(persisted(["conntrack_clear"]), ["conntrack_clear"]);
  assert.deepEqual(persisted(["port_forward_remove", "dmz_remove"]), []);
  assert.deepEqual(
    nat.supportedActions({ ...BENCH_CONTEXT, connectionStatus: "untested", availableActions: ALL_ACTIONS }),
    [],
  );
});

test("Huawei continua sem nenhuma ação e o serviço publica o desfazer junto da criação", () => {
  assert.deepEqual(createHuaweiAr280Adapter().supportedActions({ managementHost: "10.0.0.1", model: "AR280" }), []);

  const service = createRouterService({
    db: null,
    config: { nodeEnv: "production", routerMikrotikNatBenchHost: MANAGEMENT_HOST },
  });
  const row = (overrides = {}) => ({
    id: 1,
    company_id: 1,
    name: "hEX",
    brand: "mikrotik",
    model: "RB750Gr3",
    transport: "https",
    management_host: MANAGEMENT_HOST,
    management_port: 443,
    active: true,
    config_version: 1,
    connection_status: "valid",
    connection_tested_version: 1,
    firmware: "7.24.7 (long-term)",
    observed_model: "RB750Gr3",
    lan_networks: ["10.10.10.0/24"],
    wan_targets: ["ether2"],
    available_actions: ["conntrack_clear", "port_forward", "dmz"],
    ...overrides,
  });
  assert.deepEqual(service.actionsFor(row()), ALL_ACTIONS);
  assert.deepEqual(service.actionsFor(row({ lan_networks: [] })), ["conntrack_clear"]);
  assert.deepEqual(service.actionsFor(row({ active: false })), []);
  assert.deepEqual(service.actionsFor(row({ connection_status: "untested" })), []);
  assert.deepEqual(service.actionsFor(row({ connection_tested_version: 0 })), []);
  assert.deepEqual(service.actionsFor(row({ available_actions: ["conntrack_clear"] })), ["conntrack_clear"]);
  assert.deepEqual(
    service.actionsFor(row({ brand: "huawei", model: "AR280", transport: "ssh", management_port: 22 })),
    [],
  );
  assert.deepEqual(
    service.actionsFor(row({ management_host: "192.168.99.99" })),
    ALL_ACTIONS,
    "o perfil aprovado publica em qualquer IP de gerência",
  );
  assert.deepEqual(
    service.actionsFor(row({ management_host: "192.168.99.99", firmware: "7.24.6 (long-term)" })),
    [],
    "fora do host de bancada, patch sem aprovação não publica nada",
  );
});

const OPEN_ARGS = Object.freeze({
  target: { host: MANAGEMENT_HOST, model: "RB750Gr3", port: 443 },
  expectedProfile: { model: "RB750Gr3", firmware: "7.24.7 (long-term)" },
  credentials: { username: "u", password: "p" },
  trust: { httpsTrustProfile: { caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" } },
});

test("open() expõe a listagem e o desfazer só quando a ação está publicada", async () => {
  const sim = createNatSim({
    natRules: [MASQUERADE_RULE, managedPortForwardRule(), managedDmzRule(), managedMgmtExcludeRule()],
  });
  const adapter = createMikrotikRouterOsAdapter({
    benchHost: MANAGEMENT_HOST,
    requestFactory: () => sim.request,
  });
  const handle = await adapter.open(OPEN_ARGS);
  assert.equal(typeof handle.listManagedRules, "function");

  const listed = await handle.listManagedRules({ wanTargets: ["ether2"] });
  assert.equal(listed.portForwards.length, 1);
  assert.equal(listed.dmz.length, 1);
  assert.deepEqual(sim.writes(), []);

  const state = await handle.readState({ type: "port_forward_remove", wan: "ether2", ...context(), parameters: PF });
  assert.equal(state.removal.snapshot.externalPort, 18080);
  const executed = await handle.execute({ type: "port_forward_remove", wan: "ether2", parameters: PF });
  assert.equal(executed.applied, true);
  const verified = await handle.verify({ type: "port_forward_remove", wan: "ether2", parameters: PF, executeResult: executed });
  assert.equal(verified.verified, true);

  await handle.close();
  await assert.rejects(
    () => handle.listManagedRules({ wanTargets: ["ether2"] }),
    (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
  );
});

test("open() de bancada só de conntrack não lista nem remove regras", async () => {
  const sim = createNatSim({ natRules: [managedPortForwardRule(), managedDmzRule()] });
  const adapter = createMikrotikRouterOsAdapter({
    conntrackBenchHost: MANAGEMENT_HOST,
    requestFactory: () => sim.request,
  });
  const handle = await adapter.open(OPEN_ARGS);
  await assert.rejects(
    () => handle.listManagedRules({ wanTargets: ["ether2"] }),
    (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
  );
  for (const type of ["port_forward_remove", "dmz_remove"]) {
    await assert.rejects(
      () => handle.readState({ type, wan: "ether2", ...context(), parameters: type === "dmz_remove" ? DMZ : PF }),
      (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
    );
    await assert.rejects(
      () => handle.execute({ type, wan: "ether2", parameters: type === "dmz_remove" ? DMZ : PF }),
      (error) => error.code === "PRECONDITION_FAILED" && error.preSend === true,
    );
  }
  assert.deepEqual(sim.writes(), []);
  await handle.close();
});
