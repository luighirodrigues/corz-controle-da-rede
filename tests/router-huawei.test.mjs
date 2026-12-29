import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createHuaweiAr280Adapter,
  HUAWEI_AR280_SUPPORTED_FIRMWARE,
  parseHuaweiIdentity,
  parseHuaweiInterfaces,
} from "../server/routers/adapters/huawei-ar280.mjs";
import { openMdcliSession } from "../server/routers/adapters/huawei-mdcli.mjs";
import { createRouterVault } from "../server/routers/credentials.mjs";
import { createRouterService } from "../server/routers/service.mjs";
import {
  createHuaweiSshFactory,
  huaweiCapture,
  huaweiIdentity,
  huaweiStateCmd,
  HUAWEI_IDENTITY_CMD,
  HUAWEI_INTERFACES_CMD,
} from "./huawei-mdcli-sim.mjs";

const FINGERPRINT = `SHA256:${createHash("sha256").update("fixture-host-key-1").digest("base64").replace(/=+$/, "")}`;
const PARAMS = {
  target: { host: "192.168.99.177", port: 22, model: "AR280" },
  credentials: { username: "corz_ro", password: "secret" },
  trust: { sshHostFingerprint: FINGERPRINT },
  timeoutMs: 1000,
};
const PROFILE = { model: "AR280", firmware: HUAWEI_AR280_SUPPORTED_FIRMWARE };
const EMPTY_PROBE = { model: null, firmware: null, identity: null, observedState: null };

const probe = (sim = {}, params = {}) =>
  createHuaweiAr280Adapter({ sshClientFactory: createHuaweiSshFactory(sim) }).testConnection({
    ...PARAMS,
    ...params,
  });

const interfaces = (edit) => {
  const json = huaweiCapture()[HUAWEI_INTERFACES_CMD];
  edit(json.interface, (name) => json.interface.find((item) => item.name === name));
  return { [HUAWEI_INTERFACES_CMD]: json };
};

test("AR280: diagnóstico pelo shell mostra modelo, versão, nome, LAN e WAN só com consultas", async () => {
  const factory = createHuaweiSshFactory();
  const adapter = createHuaweiAr280Adapter({ sshClientFactory: factory });
  assert.deepEqual(await adapter.testConnection(PARAMS), {
    status: "valid",
    model: "AR280",
    firmware: "V600R026C00SPC100B529",
    identity: "HUAWEI",
    // MultiGE0/0/1 tem NAT mas está sem link. A WAN é sempre o nome da interface.
    observedState: { lanNetworks: ["192.168.112.0/24"], wanTargets: ["GE0/0/4"] },
  });
  assert.equal(factory.log.execs, 0);
  assert.ok(factory.log.commands.length >= 3);
  assert.ok(factory.log.commands.every((command) => command.startsWith("display ")));
  assert.equal(factory.log.closed, 1, "o terminal precisa ser liberado");
  assert.deepEqual(adapter.supportedActions({}), []);
});

test("AR280: resposta em pedaços e paginada dá o mesmo resultado", async () => {
  const expected = await probe();
  assert.deepEqual(await probe({ chunkSize: 1 }), expected);
  assert.deepEqual(await probe({ pageLines: 7, chunkSize: 5 }), expected);
});

test("AR280: falhas de conexão viram o estado certo e sempre fecham o cliente", async () => {
  const noRoute = Object.assign(new Error("connect EHOSTUNREACH"), { code: "EHOSTUNREACH" });
  const cases = [
    ["identity_mismatch", { hostKey: Buffer.from("evil-key") }],
    ["auth_failed", { acceptAuth: false }],
    ["timeout", { hangOnConnect: true }, { timeoutMs: 40 }],
    ["no_route", { connectError: noRoute }],
    ["error", { busy: true }],
    ["error", { greeting: "\r\r\n[(gl)admin@HUAWEI]\r\r\nMDCLI> " }],
    ["timeout", { greeting: "<<<unrecognized cli prompt>>>" }, { timeoutMs: 40 }],
    ["timeout", { hangOn: /physical-entitys/ }, { timeoutMs: 40 }],
    ["error", { dropOn: /interfaces/ }],
  ];
  for (const [status, sim, params] of cases) {
    const factory = createHuaweiSshFactory(sim);
    const adapter = createHuaweiAr280Adapter({ sshClientFactory: factory });
    const label = `${status} ${Object.keys(sim)}`;
    assert.deepEqual(await adapter.testConnection({ ...PARAMS, ...params }), { status, ...EMPTY_PROBE }, label);
    assert.equal(factory.log.closed, 1, label);
  }

  const wrongKey = createHuaweiSshFactory({ hostKey: Buffer.from("evil-key") });
  await createHuaweiAr280Adapter({ sshClientFactory: wrongKey }).testConnection(PARAMS);
  assert.deepEqual(wrongKey.log.commands, [], "nada é enviado antes de conferir a chave");
  assert.equal((await probe({}, { credentials: { username: "corz_ro" } })).status, "auth_failed");
});

test("AR280: cancelamento durante a leitura encerra o terminal", async () => {
  const controller = new AbortController();
  const factory = createHuaweiSshFactory({ hangOn: /interfaces/ });
  const pending = createHuaweiAr280Adapter({ sshClientFactory: factory }).testConnection({
    ...PARAMS,
    timeoutMs: 60_000,
    signal: controller.signal,
  });
  setTimeout(() => controller.abort(), 20);
  assert.equal((await pending).status, "timeout");
  assert.equal(factory.log.closed, 1);
});

test("AR280: modelo e versão são conferidos sem presumir nada", async () => {
  const identity = (overrides) => ({ responses: { [HUAWEI_IDENTITY_CMD]: huaweiIdentity(overrides) } });

  const other = await probe(identity({ "software-version": "V600R025C10SPC200B833" }));
  assert.equal(other.status, "unsupported_version");
  assert.equal(other.firmware, "V600R025C10SPC200B833");
  assert.equal(other.model, "AR280");
  assert.equal(other.observedState, null);

  assert.equal((await probe(identity({ "software-version": "V600R026C00SPC200B101" }))).status, "valid");
  assert.equal((await probe(identity({ "software-version": undefined }))).status, "unsupported_version");
  assert.equal((await probe(identity({ name: "AR651" }))).status, "identity_mismatch");
  assert.equal((await probe(identity({ name: undefined }))).status, "identity_mismatch");
  assert.equal((await probe(identity({ class: "fanModule" }))).status, "error");
  assert.deepEqual(parseHuaweiIdentity("not-json-at-all"), { model: null, firmware: null });
  assert.deepEqual(parseHuaweiIdentity(null), { model: null, firmware: null });
});

test("AR280: resposta recusada, vazia ou fora de formato nunca vira diagnóstico válido", async () => {
  const bad = [
    "               ^\r\nError: Unrecognized command found at '^' position.\r\n",
    { "ietf-netconf:rpc-error": [{ "error-message": "access denied" }] },
    '{"interface": [',
    null,
    {},
  ];
  for (const command of [HUAWEI_IDENTITY_CMD, HUAWEI_INTERFACES_CMD]) {
    for (const reply of bad) {
      const result = await probe({ responses: { [command]: reply } });
      assert.equal(result.status, "error", `${command} ${JSON.stringify(reply)}`);
    }
  }
  const huge = await probe({
    responses: { [HUAWEI_INTERFACES_CMD]: { interface: ["x".repeat(300 * 1024)] } },
    chunkSize: 32 * 1024,
  });
  assert.equal(huge.status, "error");
});

test("AR280: LAN e WAN saem só do que está ativo e sem ambiguidade", async () => {
  const up = { "ipv4-status": "up" };
  const secondWan = await probe({ responses: { [huaweiStateCmd("MultiGE0/0/1")]: up } });
  assert.deepEqual(secondWan.observedState.wanTargets, ["GE0/0/4", "MultiGE0/0/1"]);

  const lanDown = await probe({ responses: { [huaweiStateCmd("Vlanif1")]: { "ipv4-status": "down" } } });
  assert.equal(lanDown.status, "valid");
  assert.deepEqual(lanDown.observedState.lanNetworks, []);

  const noState = await probe({ responses: { [huaweiStateCmd("GE0/0/4")]: null } });
  assert.deepEqual(noState.observedState.wanTargets, []);

  const natOnVlan = await probe({
    responses: interfaces((_list, get) => (get("Vlanif1")["huawei-nat:nat"] = { "nat-enable": true })),
  });
  assert.deepEqual(natOnVlan.observedState, { lanNetworks: [], wanTargets: ["GE0/0/4"] });

  const address = (ip, mask) => ({ ip, mask, type: "main" });
  const [lan] = parseHuaweiInterfaces({
    interface: [
      {
        name: "Vlanif20",
        type: "Vlanif",
        "huawei-ip:ipv4": {
          addresses: {
            address: [
              address("10.20.31.1", "255.255.240.0"),
              address("10.30.0.1", "255.0.255.0"),
              address("169.254.1.1", "255.255.0.0"),
              address("lixo", "255.255.255.0"),
              null,
            ],
          },
        },
      },
    ],
  }).map((item) => item.addresses.map(({ network }) => network.canonical));
  assert.deepEqual(lan, ["10.20.16.0/20"]);
});

test("AR280: nome de interface hostil não chega ao terminal e excesso marca leitura incompleta", async () => {
  const nat = { "huawei-nat:nat": { "nat-enable": true }, type: "GigabitEthernet" };
  const hostile = createHuaweiSshFactory({
    responses: interfaces((list) =>
      list.push(
        { name: 'GE0/0/9"]\ncommit', ...nat },
        { name: "GE0/0/9 ?", ...nat },
        { name: "x".repeat(200), ...nat },
      ),
    ),
  });
  const result = await createHuaweiAr280Adapter({ sshClientFactory: hostile }).testConnection(PARAMS);
  assert.equal(result.status, "valid");
  assert.ok(hostile.log.commands.every((command) => !/commit|\?|xxx/.test(command)));

  const names = Array.from({ length: 40 }, (_, i) => `GE0/0/4.${i + 1}`);
  const crowded = createHuaweiSshFactory({
    responses: {
      ...interfaces((list) => list.push(...names.map((name) => ({ name, ...nat })))),
      ...Object.fromEntries(names.map((name) => [huaweiStateCmd(name), { "ipv4-status": "up" }])),
    },
  });
  const { observedState } = await createHuaweiAr280Adapter({
    sshClientFactory: crowded,
  }).testConnection(PARAMS);
  assert.equal(observedState.incomplete, true);
  assert.ok(crowded.log.commands.length <= 30);
});

test("AR280: o canal só aceita um comando de consulta por vez", async () => {
  const factory = createHuaweiSshFactory();
  const session = await openMdcliSession({
    sshClientFactory: factory,
    host: "192.168.99.177",
    port: 22,
    username: "corz_ro",
    password: "secret",
    expectedFingerprint: FINGERPRINT,
    timeoutMs: 1000,
  });
  for (const command of [
    "commit",
    "edit-config",
    "save",
    "display a\ncommit",
    "display a\rcommit",
    "display a ?",
    "display a?",
    "",
  ]) {
    await assert.rejects(session.read(command), /lista de consultas/, JSON.stringify(command));
  }
  assert.deepEqual(factory.log.commands, []);
  session.close();
  await assert.rejects(session.read(HUAWEI_INTERFACES_CMD), /encerrada/);
});

test("AR280: open exige o perfil do último teste e detecta troca; sem aprovação, não escreve", async () => {
  const factory = createHuaweiSshFactory({
    responses: {
      [HUAWEI_IDENTITY_CMD]: (count) => (count < 3 ? huaweiIdentity() : huaweiIdentity({ name: undefined })),
    },
  });
  const adapter = createHuaweiAr280Adapter({ sshClientFactory: factory, approvedFirmwares: [] });
  await assert.rejects(
    adapter.open(PARAMS),
    (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
  );
  assert.equal(factory.log.opened, 0);

  const handle = await adapter.open({ ...PARAMS, expectedProfile: PROFILE });
  assert.deepEqual(await handle.readState(), {
    ...PROFILE,
    identity: "HUAWEI",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["GE0/0/4"],
  });
  await assert.rejects(handle.readState(), /modelo e versão/, "modelo ausente não é presumido");
  await assert.rejects(
    handle.execute({ type: "conntrack_clear", parameters: {} }),
    (err) => err.status === 501 && err.preSend === true,
  );
  await handle.close();
  await handle.close();
  assert.equal(factory.log.closed, 1);
  await assert.rejects(handle.readState(), /encerrada/);

  for (const expectedProfile of [
    { ...PROFILE, firmware: "V600R026C00SPC200B101" },
    { ...PROFILE, model: "AR651" },
  ]) {
    const drifted = createHuaweiSshFactory();
    await assert.rejects(
      createHuaweiAr280Adapter({ sshClientFactory: drifted }).open({ ...PARAMS, expectedProfile }),
      (err) =>
        err.code === "ROUTER_PROFILE_CHANGED" &&
        err.preSend === true &&
        err.observedProfile.firmware === HUAWEI_AR280_SUPPORTED_FIRMWARE,
    );
    assert.equal(drifted.log.closed, 1);
  }
});

test("AR280 pelo serviço: o teste grava o diagnóstico e as ações; topologia incompleta não publica NAT", async () => {
  const config = {
    routerCredentialKey: Buffer.alloc(32, 7).toString("base64"),
    routerManagementCidrs: ["192.168.99.0/24"],
  };
  const row = {
    id: 1,
    company_id: 1,
    name: "AR280",
    brand: "huawei",
    model: "AR280",
    transport: "ssh",
    management_host: "192.168.99.177",
    management_port: 22,
    username: "corz_ro",
    ssh_host_fingerprint: FINGERPRINT,
    active: true,
    config_version: 1,
    lan_networks: ["192.168.112.0/24"],
    wan_targets: ["GE0/0/4"],
  };
  const encrypted = createRouterVault(config.routerCredentialKey).seal("secret", 1);
  const run = async (adapter) => {
    let saved;
    await createRouterService({
      db: { transaction: (fn) => fn({}) },
      config,
      adapters: { "huawei:AR280:ssh": adapter },
      repository: {
        findById: async () => row,
        findActiveTargetConflicts: async () => [],
        getEncryptedSecret: async () => encrypted,
        saveConnectionTest: async (_tx, values) => ((saved = values), row),
      },
    }).testConnection({ companyId: 1, routerId: 1 });
    return saved;
  };

  const real = createHuaweiAr280Adapter({ sshClientFactory: createHuaweiSshFactory() });
  const saved = await run(real);
  assert.equal(saved.status, "valid");
  assert.equal(saved.firmware, HUAWEI_AR280_SUPPORTED_FIRMWARE);
  assert.equal(saved.observedModel, "AR280");
  assert.equal(saved.observedIdentity, "HUAWEI");
  for (const action of ["conntrack_clear", "port_forward", "dmz"]) {
    assert.ok(saved.availableActions.includes(action), action);
  }
  const closed = await run(
    createHuaweiAr280Adapter({ sshClientFactory: createHuaweiSshFactory(), approvedFirmwares: [] }),
  );
  assert.equal(closed.status, "valid");
  assert.deepEqual(closed.availableActions, []);

  // Só a leitura completa e coerente libera NAT.
  const published = async (observedState) =>
    (
      await run({
        supportedActions: () => ["conntrack_clear", "port_forward", "dmz"],
        testConnection: async () => ({ ...PROFILE, status: "valid", identity: "HUAWEI", observedState }),
      })
    ).availableActions;
  const complete = { lanNetworks: ["192.168.112.0/24"], wanTargets: ["GE0/0/4"] };
  assert.deepEqual(await published(complete), ["conntrack_clear", "port_forward", "dmz"]);
  for (const partial of [
    null,
    { ...complete, incomplete: true },
    { lanNetworks: complete.lanNetworks },
    { wanTargets: complete.wanTargets },
    { ...complete, wanTargets: ["MultiGE0/0/1"] },
  ]) {
    assert.deepEqual(await published(partial), ["conntrack_clear"], JSON.stringify(partial));
  }
});
