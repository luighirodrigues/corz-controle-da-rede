import test from "node:test";
import assert from "node:assert/strict";
import { createMikrotikOperations } from "../server/routers/adapters/mikrotik-routeros-operations.mjs";
import { createRouterOperations } from "../server/routers/operations.mjs";

function createSimulatedRouterOs({
  natRules = [],
  filterRules = [],
  connections = [],
  topology = {
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
  },
  ackNoEffectOnPut = false,
  ackNoEffectOnDelete = false,
  // Como no hEX real: o DELETE da conexão responde OK, mas a entrada ainda aparece nas
  // próximas N leituras da tabela antes de sumir.
  deleteVisibleForReads = 0,
  delete404Ids = new Set(),
  invalidFlipsAfterReads = 0,
  ignorePlaceBefore = false,
  onRequest = null,
} = {}) {
  let nextId = 100;
  const calls = [];
  const pendingConnectionDeletes = new Map();
  const state = {
    natRules: structuredClone(natRules),
    filterRules: structuredClone(filterRules),
    connections: structuredClone(connections),
    topology: structuredClone(topology),
    natReadsAfterPut: 0,
  };

  function allocId() {
    nextId += 1;
    return `*${nextId.toString(16)}`;
  }

  async function request(method, path, { body, signal } = {}) {
    assert.ok(
      typeof path === "string" && path.startsWith("/ip/"),
      `Path deve iniciar com /ip/, recebido: ${path}`,
    );
    if (signal?.aborted) {
      throw Object.assign(new Error("Operação cancelada."), {
        name: "AbortError",
        code: "ABORT_ERR",
      });
    }
    calls.push({ method, path, body: body ? structuredClone(body) : undefined });

    if (typeof onRequest === "function") {
      const override = await onRequest({ method, path, body, signal, state, calls });
      if (override !== undefined) return override;
    }

    if (method === "GET" && path === "/ip/firewall/nat") {
      if (state.natReadsAfterPut > 0 || state.pendingInvalidId) {
        state.natReadsAfterPut += 1;
      }
      if (
        state.pendingInvalidId &&
        state.natReadsAfterPut > invalidFlipsAfterReads
      ) {
        const rule = state.natRules.find((r) => r[".id"] === state.pendingInvalidId);
        if (rule) rule.invalid = "false";
        state.pendingInvalidId = null;
      }
      return structuredClone(state.natRules);
    }

    if (method === "PUT" && path === "/ip/firewall/nat") {
      const id = allocId();
      if (ackNoEffectOnPut) {
        return { ".id": id, ...structuredClone(body) };
      }
      const record = {
        ".id": id,
        disabled: "false",
        invalid: invalidFlipsAfterReads > 0 ? "true" : "false",
        ...structuredClone(body),
      };
      const placeBefore = record["place-before"];
      delete record["place-before"];
      if (invalidFlipsAfterReads > 0) {
        state.pendingInvalidId = id;
        state.natReadsAfterPut = 0;
      }
      if (placeBefore && !ignorePlaceBefore) {
        const idx = state.natRules.findIndex((r) => r[".id"] === placeBefore);
        if (idx >= 0) {
          state.natRules.splice(idx, 0, record);
        } else {
          state.natRules.push(record);
        }
      } else {
        state.natRules.push(record);
      }
      return structuredClone(record);
    }

    if (method === "DELETE" && path.startsWith("/ip/firewall/nat/")) {
      const id = decodeURIComponent(path.slice("/ip/firewall/nat/".length));
      const idx = state.natRules.findIndex((r) => r[".id"] === id);
      if (idx === -1) {
        throw Object.assign(new Error("HTTP 404"), { status: 404 });
      }
      state.natRules.splice(idx, 1);
      return null;
    }

    if (method === "GET" && path === "/ip/firewall/filter") {
      return structuredClone(state.filterRules);
    }

    if (method === "GET" && path === "/ip/firewall/connection") {
      const rows = structuredClone(state.connections);
      for (const [id, reads] of pendingConnectionDeletes) {
        if (reads <= 1) {
          pendingConnectionDeletes.delete(id);
          state.connections = state.connections.filter((c) => c[".id"] !== id);
        } else {
          pendingConnectionDeletes.set(id, reads - 1);
        }
      }
      return rows;
    }

    if (method === "DELETE" && path.startsWith("/ip/firewall/connection/")) {
      const id = decodeURIComponent(path.slice("/ip/firewall/connection/".length));
      if (delete404Ids.has(id)) {
        throw Object.assign(new Error("HTTP 404"), { status: 404 });
      }
      if (ackNoEffectOnDelete) {
        return null;
      }
      const idx = state.connections.findIndex((c) => c[".id"] === id);
      if (idx === -1) {
        throw Object.assign(new Error("HTTP 404"), { status: 404 });
      }
      if (deleteVisibleForReads > 0) {
        pendingConnectionDeletes.set(id, deleteVisibleForReads);
        return null;
      }
      state.connections.splice(idx, 1);
      return null;
    }

    throw Object.assign(new Error(`Unexpected ${method} ${path}`), { status: 404 });
  }

  async function observeTopology({ signal } = {}) {
    if (signal?.aborted) {
      throw Object.assign(new Error("Aborted"), { name: "AbortError" });
    }
    calls.push({ method: "OBSERVE_TOPOLOGY" });
    return structuredClone(state.topology);
  }

  return { state, calls, request, observeTopology };
}

const DEFCONF_SAFE_FILTER = [
  {
    ".id": "*1",
    chain: "input",
    action: "accept",
    "connection-state": "established,related,untracked",
    disabled: "false",
    invalid: "false",
  },
  {
    ".id": "*2",
    chain: "input",
    action: "drop",
    "connection-state": "invalid",
    disabled: "false",
    invalid: "false",
  },
  {
    ".id": "*3",
    chain: "input",
    action: "drop",
    "in-interface-list": "!LAN",
    disabled: "false",
    invalid: "false",
  },
  {
    ".id": "*4",
    chain: "forward",
    action: "accept",
    "connection-state": "established,related,untracked",
    disabled: "false",
    invalid: "false",
  },
  {
    ".id": "*5",
    chain: "forward",
    action: "drop",
    "connection-state": "invalid",
    disabled: "false",
    invalid: "false",
  },
  {
    ".id": "*6",
    chain: "forward",
    action: "drop",
    "connection-state": "new",
    "connection-nat-state": "!dstnat",
    "in-interface-list": "WAN",
    disabled: "false",
    invalid: "false",
  },
];

// Mirrors operations.mjs:145-266, :703-832 validation contract against B.
function assertOrchestratorReadCompatibility(state, req) {
  assert.ok(state && typeof state === "object");
  if (req.type === "conntrack_clear") return { previousDmz: null };
  assert.ok(Array.isArray(state.lanNetworks) && state.lanNetworks.length > 0);
  assert.ok(Array.isArray(state.wanTargets) && state.wanTargets.length > 0);
  if (req.type === "port_forward") {
    assert.ok(Array.isArray(state.portForwards));
    assert.notEqual(state.portForwardPrecedenceVerified, false);
    assert.notEqual(state.dmzPrecedence, "dmz_first");
    return { previousDmz: null };
  }
  if (req.type === "dmz") {
    assert.ok(state.dmz && typeof state.dmz === "object");
    return { previousDmz: state.dmz };
  }
  return { previousDmz: null };
}

test("contract requires request function and returns { readState, execute, verify }", () => {
  assert.throws(() => createMikrotikOperations({}), /request/i);
  const sim = createSimulatedRouterOs();
  const handle = createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    timeoutMs: 2000,
  });
  assert.equal(typeof handle.readState, "function");
  assert.equal(typeof handle.execute, "function");
  assert.equal(typeof handle.verify, "function");
});

test("port_forward TCP e UDP com WAN interface e WAN IP e readback exato", async () => {
  const sim = createSimulatedRouterOs({
    filterRules: DEFCONF_SAFE_FILTER,
    topology: {
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1", "203.0.113.10"],
    },
    natRules: [
      {
        ".id": "*10",
        chain: "srcnat",
        action: "masquerade",
        "out-interface": "ether1",
        disabled: "false",
        invalid: "false",
        comment: "defconf: masquerade",
      },
      {
        ".id": "*11",
        chain: "dstnat",
        action: "dst-nat",
        protocol: "tcp",
        "in-interface": "ether1",
        "dst-port": "80",
        "to-addresses": "192.168.112.9",
        "to-ports": "80",
        disabled: "false",
        invalid: "false",
        comment: "terceiro web",
      },
    ],
  });

  // TCP on interface WAN (different internal/external port)
  const hTcp = createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    timeoutMs: 2000,
  });
  const reqTcp = {
    type: "port_forward",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1", "203.0.113.10"],
    parameters: {
      protocol: "tcp",
      externalPort: 8443,
      internalIp: "192.168.112.20",
      internalPort: 443,
      wan: "ether1",
    },
  };
  const stateTcp = await hTcp.readState(reqTcp);
  assertOrchestratorReadCompatibility(stateTcp, reqTcp);
  assert.equal(stateTcp.portForwards.length, 1);
  assert.equal(stateTcp.portForwards[0].externalPort, 80);

  const execTcp = await hTcp.execute({
    type: "port_forward",
    wan: "ether1",
    parameters: reqTcp.parameters,
    previousState: null,
  });
  assert.ok(execTcp.ruleId);

  const verTcp = await hTcp.verify({
    type: "port_forward",
    wan: "ether1",
    parameters: reqTcp.parameters,
    previousState: null,
    executeResult: execTcp,
  });
  assert.equal(verTcp.verified, true);

  // Verify third-party rule *11 was preserved untouched
  const thirdParty = sim.state.natRules.find((r) => r[".id"] === "*11");
  assert.equal(thirdParty.comment, "terceiro web");
  assert.equal(thirdParty["dst-port"], "80");

  // UDP on IP WAN
  const hUdp = createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    timeoutMs: 2000,
  });
  const reqUdp = {
    type: "port_forward",
    wan: "203.0.113.10",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1", "203.0.113.10"],
    parameters: {
      protocol: "udp",
      externalPort: 51820,
      internalIp: "192.168.112.30",
      internalPort: 51820,
      wan: "203.0.113.10",
    },
  };
  await hUdp.readState(reqUdp);
  const execUdp = await hUdp.execute({
    type: "port_forward",
    wan: "203.0.113.10",
    parameters: reqUdp.parameters,
    previousState: null,
  });
  const createdUdp = sim.state.natRules.find((r) => r[".id"] === execUdp.ruleId);
  assert.equal(createdUdp["dst-address"], "203.0.113.10");
  assert.equal(createdUdp["in-interface"], undefined);
  assert.equal(createdUdp.protocol, "udp");
  assert.match(createdUdp.comment, /^corz-panel:/);
  const verUdp = await hUdp.verify({
    type: "port_forward",
    wan: "203.0.113.10",
    parameters: reqUdp.parameters,
    previousState: null,
    executeResult: execUdp,
  });
  assert.equal(verUdp.verified, true);
});

test("port_forward aguarda saida limitada de invalid=true e falha em ACK sem efeito ou invalid persistente", async () => {
  // Flips from invalid=true to false after 2 GET reads
  const simFlip = createSimulatedRouterOs({
    filterRules: DEFCONF_SAFE_FILTER,
    invalidFlipsAfterReads: 2,
  });
  const hFlip = createMikrotikOperations({
    request: simFlip.request,
    observeTopology: simFlip.observeTopology,
    timeoutMs: 2000,
    verifyPollIntervalMs: 10,
    verifyMaxWaitMs: 300,
  });
  const req = {
    type: "port_forward",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: {
      protocol: "tcp",
      externalPort: 8080,
      internalIp: "192.168.112.20",
      internalPort: 80,
      wan: "ether1",
    },
  };
  await hFlip.readState(req);
  const execFlip = await hFlip.execute({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
  });
  const verFlip = await hFlip.verify({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
    executeResult: execFlip,
  });
  assert.equal(verFlip.verified, true);

  // Stays invalid=true past maxWait -> returns verified: false without timing out
  const simStuck = createSimulatedRouterOs({
    filterRules: DEFCONF_SAFE_FILTER,
    invalidFlipsAfterReads: 999,
  });
  const hStuck = createMikrotikOperations({
    request: simStuck.request,
    observeTopology: simStuck.observeTopology,
    timeoutMs: 2000,
    verifyPollIntervalMs: 10,
    verifyMaxWaitMs: 50,
  });
  await hStuck.readState(req);
  const execStuck = await hStuck.execute({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
  });
  const verStuck = await hStuck.verify({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
    executeResult: execStuck,
  });
  assert.equal(verStuck.verified, false);

  // ACK sem efeito on PUT -> rule never appears in GET -> verified: false
  const simGhost = createSimulatedRouterOs({
    filterRules: DEFCONF_SAFE_FILTER,
    ackNoEffectOnPut: true,
  });
  const hGhost = createMikrotikOperations({
    request: simGhost.request,
    observeTopology: simGhost.observeTopology,
    timeoutMs: 2000,
    verifyPollIntervalMs: 10,
    verifyMaxWaitMs: 50,
  });
  await hGhost.readState(req);
  const execGhost = await hGhost.execute({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
  });
  const verGhost = await hGhost.verify({
    type: "port_forward",
    wan: "ether1",
    parameters: req.parameters,
    executeResult: execGhost,
  });
  assert.equal(verGhost.verified, false);
});

test("readState falha antes de dispatched_at com topologia incompleta, divergente ou IPv6", async () => {
  const reqBase = {
    type: "port_forward",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: {
      protocol: "tcp",
      externalPort: 8080,
      internalIp: "192.168.112.20",
      internalPort: 80,
      wan: "ether1",
    },
  };

  for (const badTopo of [
    { lanNetworks: [], wanTargets: ["ether1"] },
    { lanNetworks: ["192.168.112.0/24"], wanTargets: [] },
    { lanNetworks: ["192.168.112.0/24"], wanTargets: ["ether1"], incomplete: true },
    { lanNetworks: ["10.0.0.0/24"], wanTargets: ["ether1"] },
    { lanNetworks: ["192.168.112.0/24"], wanTargets: ["ether2"] },
    null,
  ]) {
    const sim = createSimulatedRouterOs({ topology: badTopo });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(reqBase),
      (err) => err.preSend === true && err.code === "TOPOLOGY_MISMATCH",
    );
  }

  // IPv6 target rejected pre-send (NAT IPv4 only)
  const simV6 = createSimulatedRouterOs({
    topology: { lanNetworks: ["fd00:112::/64"], wanTargets: ["ether1"] },
  });
  const hV6 = createMikrotikOperations({
    request: simV6.request,
    observeTopology: simV6.observeTopology,
  });
  await assert.rejects(
    () =>
      hV6.readState({
        type: "dmz",
        wan: "ether1",
        lanNetworks: ["fd00:112::/64"],
        wanTargets: ["ether1"],
        parameters: { internalIp: "fd00:112::10", wan: "ether1" },
      }),
    (err) => err.preSend === true && err.code === "TOPOLOGY_MISMATCH",
  );
});

test("conflitos e ambiguidades em jumps, ranges/listas, alvos sobrepostos, invalid, filtro forward e gerência bloqueiam antes de escrita", async () => {
  const pfReq = {
    type: "port_forward",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: {
      protocol: "tcp",
      externalPort: 8443,
      internalIp: "192.168.112.20",
      internalPort: 443,
      wan: "ether1",
    },
  };

  // 1. Jump in dstnat
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*1",
          chain: "dstnat",
          action: "jump",
          "jump-target": "custom-nat",
          "in-interface": "ether1",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && err.code === "RULE_CONFLICT",
    );
    assert.equal(
      sim.calls.some((c) => ["PUT", "POST", "PATCH", "DELETE"].includes(c.method)),
      false,
    );
  }

  // 2. Port range overlap (8400-8500) & comma list (80,8443) & interface list / address list
  for (const badRule of [
    {
      ".id": "*2",
      chain: "dstnat",
      action: "dst-nat",
      protocol: "tcp",
      "in-interface": "ether1",
      "dst-port": "8400-8500",
      "to-addresses": "192.168.112.9",
      "to-ports": "8400-8500",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*3",
      chain: "dstnat",
      action: "dst-nat",
      protocol: "tcp",
      "in-interface": "ether1",
      "dst-port": "80,8443",
      "to-addresses": "192.168.112.9",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*4",
      chain: "dstnat",
      action: "dst-nat",
      protocol: "tcp",
      "in-interface-list": "WAN",
      "dst-port": "8443",
      "to-addresses": "192.168.112.9",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*5",
      chain: "dstnat",
      action: "dst-nat",
      protocol: "tcp",
      "dst-address-list": "public-wans",
      "dst-port": "8443",
      "to-addresses": "192.168.112.9",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*6",
      chain: "dstnat",
      action: "redirect",
      protocol: "tcp",
      "in-interface": "ether1",
      "dst-port": "8443",
      "to-ports": "8443",
      disabled: "false",
      invalid: "false",
    },
  ]) {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [badRule],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    // Either readState blocks directly OR returns conflict in portForwards and execute blocks preSend
    let blockedInRead = false;
    let state = null;
    try {
      state = await h.readState(pfReq);
    } catch (err) {
      assert.equal(err.preSend, true);
      blockedInRead = true;
    }
    if (!blockedInRead) {
      assert.ok(
        state.portForwards.some((r) => {
          if (r.conflict === true) return true;
          if (r.externalPort === 8443) return true;
          if (
            Number.isInteger(r.externalPortStart) &&
            8443 >= r.externalPortStart &&
            8443 <= r.externalPortEnd
          ) {
            return true;
          }
          return false;
        }),
      );
      await assert.rejects(
        () => h.execute({ type: "port_forward", wan: "ether1", parameters: pfReq.parameters }),
        (err) => err.preSend === true && err.code === "RULE_CONFLICT",
      );
    }
    assert.equal(
      sim.calls.some((c) => ["PUT", "POST", "PATCH", "DELETE"].includes(c.method)),
      false,
    );
  }

  // 3. Invalid active NAT or filter rule blocks pre-send
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*7",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether2",
          "dst-port": "9000",
          "to-addresses": "192.168.112.5",
          disabled: "false",
          invalid: "true",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && err.code === "PRECONDITION_FAILED",
    );
  }

  // 4. Blocking forward filter rule blocks pre-send and does NOT modify /ip/firewall/filter
  for (const blockingFilter of [
    [
      {
        ".id": "*10",
        chain: "forward",
        action: "drop",
        "in-interface": "ether1",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      {
        ".id": "*11",
        chain: "forward",
        action: "drop",
        "dst-address": "192.168.112.0/24",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      {
        ".id": "*12",
        chain: "forward",
        action: "jump",
        "jump-target": "custom-fwd",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      {
        ".id": "*13",
        chain: "forward",
        action: "accept",
        "connection-nat-state": "dstnat",
        "in-interface-list": "WAN",
        disabled: "false",
        invalid: "false",
      },
      {
        ".id": "*14",
        chain: "forward",
        action: "drop",
        disabled: "false",
        invalid: "false",
      },
    ],
  ]) {
    const sim = createSimulatedRouterOs({ filterRules: blockingFilter });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && ["PRECONDITION_FAILED", "RULE_CONFLICT"].includes(err.code),
    );
    assert.equal(
      sim.calls.some((c) => c.path?.startsWith("/ip/firewall/filter") && c.method !== "GET"),
      false,
    );
  }

  // 5. Explicit safe forward filter (accept connection-nat-state=dstnat without unverified list before drop all) works
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*20",
          chain: "forward",
          action: "accept",
          "connection-state": "established,related",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*21",
          chain: "forward",
          action: "accept",
          "connection-nat-state": "dstnat",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*22",
          chain: "forward",
          action: "drop",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const state = await h.readState(pfReq);
    assertOrchestratorReadCompatibility(state, pfReq);
  }

  // 6. Management port conflict on port_forward when management is on WAN
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        managementOnWan: true,
        managementHost: "203.0.113.2",
        managementPort: 8443,
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && err.code === "RULE_CONFLICT",
    );
  }
});

test("DMZ: ordem específica sobre DMZ, preservação de regra alheia, exclusão de gerência ou bloqueio de topologia", async () => {
  // 1. DMZ places rule AFTER existing specific rules and preserves third-party rules
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*10",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8080",
          "to-addresses": "192.168.112.10",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
          comment: "regra terceiro",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    const state = await h.readState(dmzReq);
    assertOrchestratorReadCompatibility(state, dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    const pfIdx = sim.state.natRules.findIndex((r) => r[".id"] === "*10");
    const dmzIdx = sim.state.natRules.findIndex((r) => r[".id"] === exec.ruleId);
    assert.ok(pfIdx >= 0 && dmzIdx > pfIdx);

    // Now add a new specific port_forward -> MUST use place-before DMZ and verify precedes DMZ!
    const h2 = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const pfReq = {
      type: "port_forward",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: {
        protocol: "tcp",
        externalPort: 9090,
        internalIp: "192.168.112.21",
        internalPort: 9090,
        wan: "ether1",
      },
    };
    const state2 = await h2.readState(pfReq);
    assertOrchestratorReadCompatibility(state2, pfReq);
    assert.equal(state2.dmzPrecedence, "specific_first");
    const exec2 = await h2.execute({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
    });
    const ver2 = await h2.verify({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
      executeResult: exec2,
    });
    assert.equal(ver2.verified, true);
    const newPfIdx = sim.state.natRules.findIndex((r) => r[".id"] === exec2.ruleId);
    const currentDmzIdx = sim.state.natRules.findIndex((r) => r[".id"] === exec.ruleId);
    assert.ok(newPfIdx >= 0 && newPfIdx < currentDmzIdx);
  }

  // 2. If router ignores place-before and puts port_forward AFTER DMZ -> verify fails!
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      ignorePlaceBefore: true,
      natRules: [
        {
          ".id": "*50",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      verifyPollIntervalMs: 10,
      verifyMaxWaitMs: 30,
    });
    const pfReq = {
      type: "port_forward",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: {
        protocol: "tcp",
        externalPort: 9090,
        internalIp: "192.168.112.21",
        internalPort: 9090,
        wan: "ether1",
      },
    };
    await h.readState(pfReq);
    const exec = await h.execute({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
    });
    const ver = await h.verify({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, false);
  }

  // 3. Blanket DMZ with management on WAN excludes management BEFORE DMZ without opening filter
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        ...DEFCONF_SAFE_FILTER,
        {
          ".id": "*70",
          chain: "input",
          action: "accept",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "443",
          disabled: "false",
          invalid: "false",
        },
      ],
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        managementHost: "203.0.113.2",
        managementPort: 443,
        managementOnWan: true,
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    const exclIdx = sim.state.natRules.findIndex(
      (r) => r.action === "accept" && r["dst-port"] === "443" && r.chain === "dstnat",
    );
    const dmzIdx = sim.state.natRules.findIndex((r) => r[".id"] === exec.ruleId);
    assert.ok(exclIdx >= 0 && exclIdx < dmzIdx);
    // Filter table never mutated
    assert.equal(
      sim.calls.some((c) => c.path?.startsWith("/ip/firewall/filter") && c.method !== "GET"),
      false,
    );
  }

  // 4. Blanket DMZ when management is exposed on WAN with unknown/unrestricted port -> blocks topology pre-send
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*80",
          chain: "input",
          action: "accept",
          "in-interface": "ether1",
          disabled: "false",
          invalid: "false",
        },
      ],
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        managementOnWan: true,
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () =>
        h.readState({
          type: "dmz",
          wan: "ether1",
          lanNetworks: ["192.168.112.0/24"],
          wanTargets: ["ether1"],
          parameters: { internalIp: "192.168.112.50", wan: "ether1" },
        }),
      (err) => err.preSend === true && err.code === "TOPOLOGY_MISMATCH",
    );
  }

  // 5. Third-party DMZ blocks overwriting with DMZ_CONFLICT and is preserved
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*90",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.99",
          disabled: "false",
          invalid: "false",
          comment: "dmz terceiro",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    const state = await h.readState(dmzReq);
    assert.equal(state.dmz.conflict, true);
    await assert.rejects(
      () => h.execute({ type: "dmz", wan: "ether1", parameters: dmzReq.parameters }),
      (err) => err.preSend === true && err.code === "DMZ_CONFLICT",
    );
  }
});

// Entrada de conntrack no formato do RouterOS 7.24.7 pela REST: endereço e porta em campos
// separados (conferido no hEX real), números como strings e contadores nos dois sentidos.
// Sem porta (ICMP e afins) os campos de porta simplesmente não existem.
function realConnection({
  id,
  protocol = "tcp",
  src,
  srcPort,
  dst,
  dstPort,
  replySrc = dst,
  replySrcPort = dstPort,
  replyDst = src,
  replyDstPort = srcPort,
  counters = { "orig-packets": "6", "repl-packets": "5", "orig-bytes": "343", "repl-bytes": "417" },
  extra = {},
}) {
  const withPort = (key, value) => (value === undefined ? {} : { [key]: String(value) });
  return {
    ".id": id,
    protocol,
    "src-address": src,
    ...withPort("src-port", srcPort),
    "dst-address": dst,
    ...withPort("dst-port", dstPort),
    "reply-src-address": replySrc,
    ...withPort("reply-src-port", replySrcPort),
    "reply-dst-address": replyDst,
    ...withPort("reply-dst-port", replyDstPort),
    confirmed: "true",
    dying: "false",
    ...counters,
    ...extra,
  };
}

function conntrackOps(sim, extra = {}) {
  return createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    conntrackVerifyPollMs: 5,
    conntrackVerifyMaxWaitMs: 30,
    ...extra,
  });
}

const CLEAR = { type: "conntrack_clear", parameters: {} };
const deletes = (sim) => sim.calls.filter((c) => c.method === "DELETE").map((c) => c.path);

test("conntrack_clear: snapshot em readState, DELETE individual com id+tupla, IDs reciclados, ACK sem efeito e sem confirmação na reconciliação", async () => {
  // 1. Happy path + conexão nova surgindo antes do verify (inclusive com .id reciclado para outra tupla)
  {
    const sim = createSimulatedRouterOs({
      connections: [
        realConnection({ id: "*1", src: "192.168.112.10", srcPort: 50001, dst: "1.1.1.1", dstPort: 443 }),
        realConnection({ id: "*2", protocol: "udp", src: "192.168.112.11", srcPort: 50002, dst: "8.8.8.8", dstPort: 53 }),
      ],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 2);

    // Sem POST global de remoção; só DELETEs individuais
    const writeCalls = sim.calls.filter((c) => c.method !== "GET");
    assert.deepEqual(
      writeCalls.map((c) => `${c.method} ${c.path}`),
      ["DELETE /ip/firewall/connection/*1", "DELETE /ip/firewall/connection/*2"],
    );

    sim.state.connections.push(
      realConnection({ id: "*1", src: "192.168.112.99", srcPort: 60000, dst: "9.9.9.9", dstPort: 443 }),
    );
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
    assert.equal(ver.clearedCount, 2);
  }

  // 2. .id reciclado entre readState e execute para OUTRA tupla -> nunca apagar a entrada reciclada
  {
    const sim = createSimulatedRouterOs({
      connections: [realConnection({ id: "*a", src: "192.168.112.10", srcPort: 1111, dst: "1.1.1.1", dstPort: 80 })],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);

    // Mesmos IPs e mesmo .id, só a porta de origem mudou: já é outra conexão
    sim.state.connections = [
      realConnection({ id: "*a", src: "192.168.112.10", srcPort: 2222, dst: "1.1.1.1", dstPort: 80 }),
    ];
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 0);
    assert.deepEqual(deletes(sim), []);
    assert.equal(sim.state.connections.length, 1);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
  }

  // 3. Mesma tupla com .id diferente = conexão nova legítima: não é apagada e não impede a confirmação
  {
    const sim = createSimulatedRouterOs({
      connections: [realConnection({ id: "*a", src: "192.168.112.10", srcPort: 1111, dst: "1.1.1.1", dstPort: 80 })],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    sim.state.connections = [
      realConnection({ id: "*b", src: "192.168.112.10", srcPort: 1111, dst: "1.1.1.1", dstPort: 80 }),
    ];
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 0);
    assert.deepEqual(deletes(sim), []);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
  }

  // 4. ACK sem efeito no DELETE (204 e a MESMA entrada, .id e tupla, continua) -> verified: false e sem reenvio
  {
    const sim = createSimulatedRouterOs({
      ackNoEffectOnDelete: true,
      connections: [
        realConnection({ id: "*c", protocol: "udp", src: "192.168.112.15", srcPort: 3333, dst: "8.8.8.8", dstPort: 53 }),
      ],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    const deleteCallsBeforeVerify = deletes(sim).length;
    assert.equal(deleteCallsBeforeVerify, 1);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
    assert.equal(deletes(sim).length, deleteCallsBeforeVerify);
  }

  // 5. 404 no DELETE (a entrada expirou antes) e tupla ausente no verify -> verified: true, clearedCount: 0
  {
    const sim = createSimulatedRouterOs({
      delete404Ids: new Set(["*d"]),
      connections: [realConnection({ id: "*d", src: "192.168.112.15", srcPort: 4444, dst: "1.1.1.1", dstPort: 443 })],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 0);
    sim.state.connections = [];
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
  }

  // 6. Reconciliação NUNCA confirma conntrack_clear, nem com tabela vazia
  {
    const sim = createSimulatedRouterOs({ connections: [] });
    const h = conntrackOps(sim);
    const rec = await h.verify({ ...CLEAR, reconcile: true });
    assert.equal(rec.verified, false);
  }
});

test("conntrack_clear: a chave inclui as quatro portas; conexão nova entre os mesmos IPs não impede a confirmação", async () => {
  // Defeito do RouterOS 7.24.7: sem as portas na chave, qualquer conexão nova entre os mesmos IPs
  // (a própria leitura do painel, um Winbox reconectado, um broadcast UDP recorrente) parecia
  // "ainda presente" e a limpeza real terminava inconclusiva.
  const sim = createSimulatedRouterOs({
    connections: [
      realConnection({ id: "*96", protocol: "udp", src: "192.168.99.49", srcPort: 50862, dst: "255.255.255.255", dstPort: 5001 }),
      realConnection({ id: "*9D", src: "172.30.0.1", srcPort: 51726, dst: "192.168.99.38", dstPort: 8291 }),
    ],
  });
  const h = conntrackOps(sim);
  const state = await h.readState(CLEAR);
  assert.equal(state.conntrackEntries, 2);
  const exec = await h.execute(CLEAR);
  assert.equal(exec.clearedCount, 2);

  // Depois da limpeza o Winbox reconecta (outra porta de origem, mesmos IPs e porta de destino) e o
  // broadcast UDP volta com a mesma tupla, mas com outro .id
  sim.state.connections.push(
    realConnection({ id: "*B2", src: "172.30.0.1", srcPort: 51999, dst: "192.168.99.38", dstPort: 8291 }),
    realConnection({ id: "*B5", protocol: "udp", src: "192.168.99.49", srcPort: 50862, dst: "255.255.255.255", dstPort: 5001, counters: { "orig-packets": "1", "repl-packets": "0", "orig-bytes": "257", "repl-bytes": "0" } }),
  );
  const ver = await h.verify({ ...CLEAR, executeResult: exec });
  assert.equal(ver.verified, true);
  assert.equal(ver.clearedCount, 2);
});

test("conntrack_clear: .id reaproveitado pelo RouterOS para a mesma tupla só conta como recriado se algum contador regrediu", async () => {
  // Medido no hEX real: o broadcast UDP *11A foi apagado e voltou com o MESMO .id e a mesma tupla,
  // mas com pacotes 448 -> 2 e bytes 108416 -> 484 (conexão nova). Contador só cresce numa entrada viva.
  const udp = (counters) =>
    realConnection({
      id: "*11A",
      protocol: "udp",
      src: "192.168.99.35",
      srcPort: 6537,
      dst: "192.168.99.255",
      dstPort: 6537,
      counters,
    });
  const before = { "orig-packets": "448", "repl-packets": "0", "orig-bytes": "108416", "repl-bytes": "0" };

  // a) recriada: contadores regrediram -> a limpeza ocorreu e o verify confirma
  {
    const sim = createSimulatedRouterOs({ connections: [udp(before)] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 1);
    sim.state.connections.push(udp({ "orig-packets": "2", "repl-packets": "0", "orig-bytes": "484", "repl-bytes": "0" }));
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
  }

  // b) mesma entrada: contadores iguais ou maiores (ACK sem efeito no DELETE) -> NÃO confirma
  for (const after of [
    before,
    { "orig-packets": "452", "repl-packets": "0", "orig-bytes": "109384", "repl-bytes": "0" },
  ]) {
    const sim = createSimulatedRouterOs({ ackNoEffectOnDelete: true, connections: [udp(before)] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    sim.state.connections = [udp(after)];
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
  }

  // c) contadores ausentes na leitura nova: sem prova de recriação, é a mesma entrada
  {
    const sim = createSimulatedRouterOs({ ackNoEffectOnDelete: true, connections: [udp(before)] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    sim.state.connections = [udp({})];
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
  }

  // d) entrada recriada com o mesmo .id entre readState e execute: não é a do snapshot, não se apaga
  {
    const sim = createSimulatedRouterOs({ connections: [udp(before)] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    sim.state.connections = [udp({ "orig-packets": "1", "repl-packets": "0", "orig-bytes": "242", "repl-bytes": "0" })];
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 0);
    assert.deepEqual(deletes(sim), []);
  }
});

test("conntrack_clear: contadores iguais com tempo restante maior provam recriação; fasttrack, hw-offload e timeout ilegível não contam", async () => {
  // Medido no hEX real pelo painel: o keepalive SIP 10.10.10.254:5060 -> 187.86.158.85:5060
  // (1/0 pacotes) foi apagado e voltou em seguida com o mesmo .id, a mesma tupla e os MESMOS
  // contadores; só o tempo restante subiu. Sem esse sinal a limpeza terminava inconclusiva.
  const sipCounters = { "orig-packets": "1", "repl-packets": "0", "orig-bytes": "512", "repl-bytes": "0" };
  const sip = (timeout, extra = {}) =>
    realConnection({
      id: "*228",
      protocol: "udp",
      src: "10.10.10.254",
      srcPort: 5060,
      dst: "187.86.158.85",
      dstPort: 5060,
      counters: sipCounters,
      extra: { timeout, fasttrack: "false", "hw-offload": "false", ...extra },
    });

  const run = async ({ snapshot, after, ackNoEffect = false }) => {
    const sim = createSimulatedRouterOs({ ackNoEffectOnDelete: ackNoEffect, connections: [snapshot] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    sim.state.connections = [after];
    return { exec, ver: await h.verify({ ...CLEAR, executeResult: exec }), sim };
  };

  // a) recriada: mesmos contadores e tempo restante maior (vários formatos de duração) -> confirma
  for (const [beforeTimeout, afterTimeout] of [
    ["59m52s", "59m59s"],
    ["59m52s", "1h"],
    ["4s500ms", "5s"],
    ["00:59:52", "00:59:59"],
    ["23h59m46s", "1d"],
    ["6d23h", "1w"],
  ]) {
    const { exec, ver } = await run({ snapshot: sip(beforeTimeout), after: sip(afterTimeout) });
    assert.equal(exec.clearedCount, 1);
    assert.equal(ver.verified, true, `${beforeTimeout} -> ${afterTimeout}`);
  }

  // b) mesma entrada (ACK sem efeito): mesmos contadores e tempo restante igual ou menor -> NÃO confirma
  for (const afterTimeout of ["59m52s", "59m50s"]) {
    const { ver } = await run({ snapshot: sip("59m52s"), after: sip(afterTimeout), ackNoEffect: true });
    assert.equal(ver.verified, false, afterTimeout);
  }

  // c) mesma entrada que recebeu pacote: contadores maiores e tempo maior -> NÃO confirma
  {
    const more = realConnection({
      id: "*228",
      protocol: "udp",
      src: "10.10.10.254",
      srcPort: 5060,
      dst: "187.86.158.85",
      dstPort: 5060,
      counters: { ...sipCounters, "orig-packets": "2", "orig-bytes": "1024" },
      extra: { timeout: "1h", fasttrack: "false", "hw-offload": "false" },
    });
    const { ver } = await run({ snapshot: sip("59m52s"), after: more, ackNoEffect: true });
    assert.equal(ver.verified, false);
  }

  // d) fasttrack/hw-offload: tráfego pode não passar pelos contadores -> o tempo não prova nada
  for (const flags of [{ fasttrack: "true" }, { "hw-offload": "true" }]) {
    const { ver } = await run({ snapshot: sip("59m52s", flags), after: sip("1h", flags), ackNoEffect: true });
    assert.equal(ver.verified, false, JSON.stringify(flags));
    const { ver: verAfterOnly } = await run({ snapshot: sip("59m52s"), after: sip("1h", flags), ackNoEffect: true });
    assert.equal(verAfterOnly.verified, false, `só depois: ${JSON.stringify(flags)}`);
  }

  // e) tempo restante ausente ou ilegível em qualquer leitura -> sem prova, mesma entrada
  for (const [beforeTimeout, afterTimeout] of [
    [undefined, "1h"],
    ["59m52s", undefined],
    ["59m52s", "never"],
    ["59m52s", "1h 2m"],
    ["59m52s", ""],
  ]) {
    const { ver } = await run({ snapshot: sip(beforeTimeout), after: sip(afterTimeout), ackNoEffect: true });
    assert.equal(ver.verified, false, `${beforeTimeout} -> ${afterTimeout}`);
  }

  // f) sem nenhum contador legível no snapshot -> o tempo sozinho não prova recriação
  {
    const bare = (timeout) =>
      realConnection({
        id: "*228",
        protocol: "udp",
        src: "10.10.10.254",
        srcPort: 5060,
        dst: "187.86.158.85",
        dstPort: 5060,
        counters: {},
        extra: { timeout },
      });
    const { ver } = await run({ snapshot: bare("59m52s"), after: bare("1h"), ackNoEffect: true });
    assert.equal(ver.verified, false);
  }

  // g) contadores do fasttrack também entram na regressão: fasttrack zerado prova recriação
  {
    const ft = (packets) =>
      realConnection({
        id: "*230",
        src: "10.10.10.253",
        srcPort: 64066,
        dst: "152.236.18.37",
        dstPort: 443,
        counters: { ...sipCounters, "orig-fasttrack-packets": packets, "repl-fasttrack-packets": packets },
        extra: { timeout: "23h59m50s", fasttrack: "true" },
      });
    const recreated = await run({ snapshot: ft("900"), after: ft("0") });
    assert.equal(recreated.ver.verified, true);
    const same = await run({ snapshot: ft("900"), after: ft("950"), ackNoEffect: true });
    assert.equal(same.ver.verified, false);
  }

  // h) recriada entre readState e execute (mesmos contadores, tempo maior): não se apaga a entrada nova
  {
    const sim = createSimulatedRouterOs({ connections: [sip("59m40s")] });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    sim.state.connections = [sip("59m59s")];
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 0);
    assert.deepEqual(deletes(sim), []);
  }
});

test("conntrack_clear: DELETE aceito com remoção atrasada (hEX real) é confirmado relendo a tabela; ACK sem efeito continua inconclusivo", async () => {
  // Medido no hEX real: DELETE -> 204 e a entrada ainda aparece por 0,3–0,7 s. O verify do
  // painel rodava 0,4 s depois do último DELETE e via o SIP (2/0, 59m56s -> 59m54s) "presente".
  const sip = () =>
    realConnection({
      id: "*273",
      protocol: "udp",
      src: "10.10.10.254",
      srcPort: 5060,
      dst: "187.86.158.85",
      dstPort: 5060,
      replyDst: "192.168.99.38",
      counters: { "orig-packets": "2", "repl-packets": "0", "orig-bytes": "72", "repl-bytes": "0" },
      extra: { timeout: "59m56s" },
    });
  const reads = (sim) =>
    sim.calls.filter((c) => c.method === "GET" && c.path === "/ip/firewall/connection").length;

  // a) entrada ainda visível nas duas leituras seguintes ao DELETE: confirma relendo
  {
    const sim = createSimulatedRouterOs({ deleteVisibleForReads: 2, connections: [sip()] });
    const h = conntrackOps(sim, { conntrackVerifyPollMs: 1, conntrackVerifyMaxWaitMs: 200 });
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 1);
    const before = reads(sim);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.deepEqual(ver, { verified: true, clearedCount: 1 });
    assert.equal(reads(sim) - before, 3, "duas leituras ainda com a entrada, a terceira sem");
  }

  // b) ACK sem efeito: a entrada continua e o verify desiste no limite de espera
  {
    const sim = createSimulatedRouterOs({ ackNoEffectOnDelete: true, connections: [sip()] });
    const h = conntrackOps(sim, { conntrackVerifyPollMs: 5, conntrackVerifyMaxWaitMs: 40 });
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    const before = reads(sim);
    const startedAt = Date.now();
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
    assert.ok(reads(sim) - before >= 2, "releu a tabela antes de desistir");
    assert.ok(Date.now() - startedAt < 1000, "respeita o limite de espera");
  }

  // c) sem espera configurada: uma leitura só, como antes
  {
    const sim = createSimulatedRouterOs({ deleteVisibleForReads: 3, connections: [sip()] });
    const h = conntrackOps(sim, { conntrackVerifyMaxWaitMs: 0 });
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    const before = reads(sim);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
    assert.equal(reads(sim) - before, 1);
  }

  // d) entrada ilegível com .id do snapshot: não melhora esperando, desiste na hora
  {
    const sim = createSimulatedRouterOs({ deleteVisibleForReads: 3, connections: [sip()] });
    const h = conntrackOps(sim, { conntrackVerifyPollMs: 1, conntrackVerifyMaxWaitMs: 200 });
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    sim.state.connections = [{ ".id": "*273", protocol: "udp" }];
    const before = reads(sim);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
    assert.equal(reads(sim) - before, 1);
  }

  // e) a espera nunca passa do limite de tempo da chamada (60% do timeout)
  {
    const sim = createSimulatedRouterOs({ ackNoEffectOnDelete: true, connections: [sip()] });
    const h = conntrackOps(sim, { timeoutMs: 100, conntrackVerifyPollMs: 5, conntrackVerifyMaxWaitMs: 5000 });
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    const startedAt = Date.now();
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, false);
    assert.ok(Date.now() - startedAt < 100, `esperou ${Date.now() - startedAt} ms`);
  }
});

test("conntrack_clear: a conexão do painel com a gerência do roteador fica fora do snapshot e nunca é apagada", async () => {
  const panelHttps = realConnection({ id: "*A5", src: "172.32.1.15", srcPort: 56058, dst: "192.168.99.38", dstPort: 443 });
  const sim = createSimulatedRouterOs({
    connections: [
      panelHttps,
      realConnection({ id: "*A4", src: "10.10.10.253", srcPort: 64069, dst: "172.172.255.218", dstPort: 443 }),
      // Winbox (8291) na mesma máquina: não é a gerência do painel, entra no snapshot
      realConnection({ id: "*9D", src: "172.30.0.1", srcPort: 51726, dst: "192.168.99.38", dstPort: 8291 }),
      // UDP para a mesma porta e TCP para outro IP da porta 443: também entram
      realConnection({ id: "*B0", protocol: "udp", src: "172.32.1.15", srcPort: 5353, dst: "192.168.99.38", dstPort: 443 }),
      realConnection({ id: "*B1", src: "10.10.10.253", srcPort: 64070, dst: "192.168.99.99", dstPort: 443 }),
    ],
  });
  const h = conntrackOps(sim, { managementHost: "192.168.99.38", managementPort: 443 });
  const state = await h.readState(CLEAR);
  assert.equal(state.conntrackEntries, 4);
  assert.equal(state.conntrackManagementEntries, 1);

  // A sessão do painel é recriada entre readState e execute (outro .id): continua fora
  sim.state.connections.push(
    realConnection({ id: "*A6", src: "172.32.1.15", srcPort: 56070, dst: "192.168.99.38", dstPort: 443 }),
  );
  const exec = await h.execute(CLEAR);
  assert.equal(exec.clearedCount, 4);
  assert.equal(deletes(sim).includes("/ip/firewall/connection/*A5"), false);
  assert.equal(deletes(sim).includes("/ip/firewall/connection/*A6"), false);
  assert.equal(deletes(sim).length, 4);
  assert.ok(sim.state.connections.some((c) => c[".id"] === "*A5"));

  // Mesmo a sessão do painel continuando com o mesmo .id e a mesma tupla, o verify a ignora
  const ver = await h.verify({ ...CLEAR, executeResult: exec });
  assert.equal(ver.verified, true);
  assert.equal(ver.clearedCount, 4);

  // Sem host/porta de gerência conhecidos nada é excluído (o adaptador sempre repassa os do alvo)
  const sim2 = createSimulatedRouterOs({ connections: [panelHttps] });
  const h2 = conntrackOps(sim2);
  assert.equal((await h2.readState(CLEAR)).conntrackEntries, 1);
});

test("conntrack_clear: entrada sem portas (ICMP) funciona; sem .id, sem tupla ou com porta inválida falha antes do envio", async () => {
  // ICMP: a REST não devolve campos de porta
  {
    const ping = realConnection({ id: "*P1", protocol: "icmp", src: "10.10.10.253", dst: "8.8.8.8" });
    assert.equal("src-port" in ping, false);
    const sim = createSimulatedRouterOs({ connections: [ping] });
    const h = conntrackOps(sim);
    assert.equal((await h.readState(CLEAR)).conntrackEntries, 1);
    const exec = await h.execute(CLEAR);
    assert.equal(exec.clearedCount, 1);
    assert.deepEqual(deletes(sim), ["/ip/firewall/connection/*P1"]);
    const ver = await h.verify({ ...CLEAR, executeResult: exec });
    assert.equal(ver.verified, true);
  }

  // Entrada inválida no readState: PRECONDITION_FAILED pré-envio e nenhum DELETE
  const valid = realConnection({ id: "*1", src: "10.10.10.10", srcPort: 1, dst: "1.1.1.1", dstPort: 80 });
  const broken = {
    "sem .id": { ...valid, ".id": undefined },
    "sem protocolo": { ...valid, protocol: "" },
    "sem origem": { ...valid, "src-address": "" },
    "sem destino": { ...valid, "dst-address": undefined },
    "porta não numérica": { ...valid, "dst-port": "https" },
    "porta fora da faixa": { ...valid, "src-port": "70000" },
  };
  for (const [label, entry] of Object.entries(broken)) {
    const sim = createSimulatedRouterOs({ connections: [valid, entry] });
    const h = conntrackOps(sim);
    await assert.rejects(
      () => h.readState(CLEAR),
      (err) => err.code === "PRECONDITION_FAILED" && err.preSend === true,
      label,
    );
    assert.deepEqual(deletes(sim), [], label);
  }

  // No verify, entrada ilegível sem como provar que não é do snapshot -> não confirma
  {
    const sim = createSimulatedRouterOs({
      connections: [realConnection({ id: "*1", src: "10.10.10.10", srcPort: 1, dst: "1.1.1.1", dstPort: 80 })],
    });
    const h = conntrackOps(sim);
    await h.readState(CLEAR);
    const exec = await h.execute(CLEAR);
    sim.state.connections = [{ protocol: "tcp" }];
    assert.equal((await h.verify({ ...CLEAR, executeResult: exec })).verified, false);
    sim.state.connections = [{ ".id": "*1", protocol: "tcp" }];
    assert.equal((await h.verify({ ...CLEAR, executeResult: exec })).verified, false);
    // ...mas uma entrada ilegível com .id que não é do snapshot é só uma conexão estranha e nova
    sim.state.connections = [{ ".id": "*9", protocol: "tcp" }];
    assert.equal((await h.verify({ ...CLEAR, executeResult: exec })).verified, true);
  }
});

test("sem preSend após possível escrita, timeout e reconciliação somente com prova atribuível", async () => {
  // 1. Timeout/500 during DELETE after possible write MUST NOT set preSend: true
  {
    const sim = createSimulatedRouterOs({
      connections: [
        realConnection({ id: "*1", src: "192.168.112.10", srcPort: 5000, dst: "1.1.1.1", dstPort: 80 }),
      ],
      onRequest: async ({ method }) => {
        if (method === "DELETE") {
          const err = new Error("HTTP 500 internal");
          err.status = 500;
          err.preSend = true; // hostile transport tag must be stripped after write!
          throw err;
        }
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    await assert.rejects(
      () => h.execute({ type: "conntrack_clear", parameters: {} }),
      (err) => err.preSend !== true,
    );
  }

  // 2. Timeout during PUT /ip/firewall/nat MUST NOT set preSend: true
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      onRequest: async ({ method, path }) => {
        if (method === "PUT" && path === "/ip/firewall/nat") {
          await new Promise((r) => setTimeout(r, 200));
          return { ".id": "*x" };
        }
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      timeoutMs: 40,
    });
    const pfReq = {
      type: "port_forward",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "ether1",
      },
    };
    await h.readState(pfReq);
    await assert.rejects(
      () => h.execute({ type: "port_forward", wan: "ether1", parameters: pfReq.parameters }),
      (err) => err.preSend !== true && err.code === "TIMEOUT",
    );
  }

  // 3. Reconcile port_forward/dmz: confirms ONLY with exact panel tag attributable to attempt!
  {
    const pfParams = {
      protocol: "tcp",
      externalPort: 8443,
      internalIp: "192.168.112.20",
      internalPort: 443,
      wan: "ether1",
    };

    // Untagged third-party matching rule -> inconclusive (verified: false)
    const simUntagged = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*99",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.20",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
          comment: "manual admin rule",
        },
      ],
    });
    const hUntagged = createMikrotikOperations({
      request: simUntagged.request,
      observeTopology: simUntagged.observeTopology,
    });
    assert.equal(
      (
        await hUntagged.verify({
          type: "port_forward",
          wan: "ether1",
          parameters: pfParams,
          reconcile: true,
        })
      ).verified,
      false,
    );

    // Properly tagged rule ordered before DMZ -> verified: true
    const simTagged = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*98",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.20",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
          comment:
            "corz-panel:pf:v1;wan=ether1;proto=tcp;ext=8443;ip=192.168.112.20;int=443",
        },
        {
          ".id": "*99",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
      ],
    });
    const hTagged = createMikrotikOperations({
      request: simTagged.request,
      observeTopology: simTagged.observeTopology,
    });
    assert.equal(
      (
        await hTagged.verify({
          type: "port_forward",
          wan: "ether1",
          parameters: pfParams,
          reconcile: true,
        })
      ).verified,
      true,
    );
    assert.equal(
      (
        await hTagged.verify({
          type: "dmz",
          wan: "ether1",
          parameters: { internalIp: "192.168.112.50", wan: "ether1" },
          reconcile: true,
        })
      ).verified,
      true,
    );

    // Untagged DMZ rule -> reconcile returns verified: false
    const simUntaggedDmz = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*99",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "manual dmz",
        },
      ],
    });
    const hUntaggedDmz = createMikrotikOperations({
      request: simUntaggedDmz.request,
      observeTopology: simUntaggedDmz.observeTopology,
    });
    assert.equal(
      (
        await hUntaggedDmz.verify({
          type: "dmz",
          wan: "ether1",
          parameters: { internalIp: "192.168.112.50", wan: "ether1" },
          reconcile: true,
        })
      ).verified,
      false,
    );
  }
});

test("cenários extras: DMZ com !managementHost via wanAddresses, dmz_first bloqueado, readback divergente e sanitização de erros", async () => {
  // 1. DMZ with managementHost off-WAN verified by wanAddresses -> uses !managementHost atomically
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        wanAddresses: ["203.0.113.10"],
        managementHost: "10.20.0.1",
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const rule = sim.state.natRules.find((r) => r[".id"] === exec.ruleId);
    assert.equal(rule["dst-address"], "!10.20.0.1");
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    const rec = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      reconcile: true,
    });
    assert.equal(rec.verified, true);
  }

  // 2. Existing specific rule AFTER DMZ (dmz_first) blocks both port_forward and dmz pre-send
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*1",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
        {
          ".id": "*2",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "80",
          "to-addresses": "192.168.112.10",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
          comment: "terceiro depois da dmz",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () =>
        h.readState({
          type: "port_forward",
          wan: "ether1",
          lanNetworks: ["192.168.112.0/24"],
          wanTargets: ["ether1"],
          parameters: {
            protocol: "tcp",
            externalPort: 8443,
            internalIp: "192.168.112.20",
            internalPort: 443,
            wan: "ether1",
          },
        }),
      (err) => err.preSend === true && err.code === "RULE_CONFLICT",
    );
  }

  // 3. Exact readback mismatch on port_forward (e.g. modified to-ports or added modifier) -> verified: false
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      onRequest: async ({ method, path, body, state }) => {
        if (method === "PUT" && path === "/ip/firewall/nat") {
          const rec = {
            ".id": "*55",
            disabled: "false",
            invalid: "false",
            ...structuredClone(body),
            "to-ports": "9999", // silently altered!
          };
          state.natRules.push(rec);
          return structuredClone(rec);
        }
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      verifyPollIntervalMs: 5,
      verifyMaxWaitMs: 20,
    });
    const pfReq = {
      type: "port_forward",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "ether1",
      },
    };
    await h.readState(pfReq);
    const exec = await h.execute({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
    });
    const ver = await h.verify({
      type: "port_forward",
      wan: "ether1",
      parameters: pfReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, false);
  }

  // 4. Sanitization of sensitive transport errors & execute without readState
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      onRequest: async ({ method }) => {
        if (method === "GET") return undefined;
        const err = new Error("Bearer secret-router-password-xyz rejected");
        err.status = 401;
        throw err;
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const pfReq = {
      type: "port_forward",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: {
        protocol: "tcp",
        externalPort: 8443,
        internalIp: "192.168.112.20",
        internalPort: 443,
        wan: "ether1",
      },
    };
    // Direct execute without readState -> preSend: true, zero writes
    await assert.rejects(
      () => h.execute({ type: "port_forward", wan: "ether1", parameters: pfReq.parameters }),
      (err) => err.preSend === true && err.code === "PRECONDITION_FAILED",
    );
    await h.readState(pfReq);
    await assert.rejects(
      () => h.execute({ type: "port_forward", wan: "ether1", parameters: pfReq.parameters }),
      (err) =>
        err.preSend === false &&
        err.code === "AUTH_FAILED" &&
        !err.message.includes("secret-router-password-xyz"),
    );
  }

  // 5. Partial conntrack DELETE failure after 1st DELETE MUST NOT have preSend: true
  {
    let deleteCount = 0;
    const sim = createSimulatedRouterOs({
      connections: [
        realConnection({ id: "*1", src: "192.168.112.10", srcPort: 5000, dst: "1.1.1.1", dstPort: 80 }),
        realConnection({ id: "*2", src: "192.168.112.11", srcPort: 5001, dst: "1.1.1.1", dstPort: 443 }),
      ],
      onRequest: async ({ method }) => {
        if (method === "DELETE") {
          deleteCount += 1;
          if (deleteCount === 2) {
            throw Object.assign(new Error("ECONNRESET"), { code: "ECONNRESET" });
          }
          return null;
        }
      },
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    await assert.rejects(
      () => h.execute({ type: "conntrack_clear", parameters: {} }),
      (err) => err.preSend === false && err.code === "NO_ROUTE",
    );
  }
});

function createInMemoryOperationsHarness(sim) {
  const rows = [];
  let nextRowId = 1;
  let liveLockHeld = false;
  let dispatchedObserved = false;

  const router = {
    id: 42,
    company_id: 7,
    active: true,
    config_version: 3,
    connection_status: "valid",
    connection_tested_version: 3,
    lan_networks: sim.state.topology.lanNetworks,
    wan_targets: sim.state.topology.wanTargets,
    available_actions: ["port_forward", "dmz", "conntrack_clear"],
  };
  const company = { id: 7, active: true };

  function makeExecutor() {
    return {
      async query(text, params = []) {
        if (text.includes("pg_advisory_xact_lock")) return { rows: [] };
        if (text.includes("pg_try_advisory_lock")) {
          if (liveLockHeld) return { rows: [{ acquired: false }] };
          liveLockHeld = true;
          return { rows: [{ acquired: true }] };
        }
        if (text.includes("pg_advisory_unlock")) {
          liveLockHeld = false;
          return { rows: [{ unlocked: true }] };
        }
        if (text.includes("set_config(name")) return { rows: [] };
        if (text.includes("FROM router_operations") && text.includes("idempotency_key=$3")) {
          const found = rows.find(
            (r) =>
              r.company_id === params[0] &&
              r.router_id === params[1] &&
              r.idempotency_key === params[2],
          );
          return { rows: found ? [found] : [] };
        }
        if (text.includes("FROM router_operations") && text.includes("status = 'running'")) {
          const blocking = rows.find(
            (r) =>
              r.router_id === params[0] &&
              (r.status === "running" || (r.status === "inconclusive" && r.resolved_at === null)),
          );
          return { rows: blocking ? [blocking] : [] };
        }
        if (text.startsWith("INSERT INTO router_operations")) {
          const row = {
            id: nextRowId++,
            company_id: params[0],
            router_id: params[1],
            user_id: params[2],
            config_version: params[3],
            type: params[4],
            parameters: JSON.parse(params[5]),
            idempotency_key: params[6],
            status: "running",
            dispatched_at: null,
            previous_state: null,
            result: null,
            created_at: new Date(),
            finished_at: null,
            resolved_at: null,
          };
          rows.push(row);
          return { rows: [row] };
        }
        if (text.includes("FROM router_operations WHERE id=$1")) {
          const found = rows.find((r) => r.id === params[0]);
          return { rows: found ? [found] : [] };
        }
        if (text.includes("SET dispatched_at=now()")) {
          const row = rows.find((r) => r.id === params[1] && r.status === "running");
          if (!row) return { rows: [] };
          row.dispatched_at = new Date();
          row.previous_state = params[0] ? JSON.parse(params[0]) : null;
          dispatchedObserved = true;
          return { rows: [{ id: row.id }] };
        }
        if (text.includes("UPDATE router_operations") && text.includes("SET status='failed'")) {
          const row = rows.find((r) => r.id === params[1] && r.status === "running");
          if (!row) return { rows: [] };
          row.status = "failed";
          row.finished_at = new Date();
          row.result = JSON.parse(params[0]);
          return { rows: [row] };
        }
        if (text.includes("UPDATE router_operations") && text.includes("SET status=$1")) {
          const row = rows.find((r) => r.id === params[3] && r.status === "running");
          if (!row) return { rows: [] };
          row.status = params[0];
          row.finished_at = new Date();
          row.result = JSON.parse(params[1]);
          row.previous_state = params[2] ? JSON.parse(params[2]) : null;
          return { rows: [row] };
        }
        throw new Error(`Unexpected SQL in test double: ${text}`);
      },
    };
  }

  const executor = makeExecutor();
  const db = {
    query: (text, params) => executor.query(text, params),
    transaction: (cb) => cb(executor),
    withSession: (cb) =>
      cb({
        query: (text, params) => executor.query(text, params),
        transaction: (cb2) => cb2(executor),
        destroy: () => {},
      }),
  };

  const routerService = {
    actionsFor: () => router.available_actions,
    openTarget: async () =>
      createMikrotikOperations({
        request: sim.request,
        observeTopology: sim.observeTopology,
        verifyPollIntervalMs: 5,
        verifyMaxWaitMs: 25,
      }),
  };

  const ops = createRouterOperations({
    db,
    routerService,
    authorizeRouter: async () => ({ company, router, role: "admin" }),
  });

  return {
    ops,
    rows,
    wasDispatched: () => dispatchedObserved,
  };
}

test("achado 1: DMZ detecta accept sem escopo WAN, bloqueia jump/acao/matcher ambiguo, nao para em drop condicional e aceita defconf RB750Gr3", async () => {
  const dmzReq = {
    type: "dmz",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: { internalIp: "192.168.112.50", wan: "ether1" },
  };

  // 1a. Accept sem in-interface/dst-address (sem escopo WAN) antes de drop defconf deve excluir 8291
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*1",
          chain: "input",
          action: "accept",
          protocol: "tcp",
          "dst-port": "8291",
          disabled: "false",
          invalid: "false",
        },
        ...DEFCONF_SAFE_FILTER,
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      verifyPollIntervalMs: 5,
      verifyMaxWaitMs: 20,
    });
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    const excl = sim.state.natRules.find(
      (r) =>
        r.chain === "dstnat" &&
        r.action === "accept" &&
        r["dst-port"] === "8291" &&
        r["in-interface"] === "ether1" &&
        !r["dst-address"],
    );
    assert.ok(excl, "deve criar dmz-mgmt-exclude para porta 8291 sem escopo WAN no input");
  }

  // 1b. Drop condicional (src-address-list, connection-nat-state, connection-state=new, dst-address-list) nao encerra varredura
  for (const conditionalDrop of [
    {
      ".id": "*c1",
      chain: "input",
      action: "drop",
      "src-address-list": "blacklist",
      "in-interface-list": "WAN",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*c2",
      chain: "input",
      action: "drop",
      "connection-nat-state": "!dstnat",
      "in-interface": "ether1",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*c3",
      chain: "input",
      action: "reject",
      "connection-state": "new",
      "in-interface": "ether1",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*c4",
      chain: "input",
      action: "drop",
      "dst-address-list": "blocked-local",
      "in-interface": "ether1",
      disabled: "false",
      invalid: "false",
    },
  ]) {
    const sim = createSimulatedRouterOs({
      filterRules: [
        conditionalDrop,
        {
          ".id": "*a1",
          chain: "input",
          action: "accept",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8291",
          disabled: "false",
          invalid: "false",
        },
        ...DEFCONF_SAFE_FILTER,
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    assert.ok(
      sim.state.natRules.some((r) => r.action === "accept" && r["dst-port"] === "8291"),
      "drop condicional nao pode ocultar accept 8291 posterior",
    );
  }

  // 1c. Jump, acao desconhecida/return e matchers ambiguos no input bloqueiam DMZ pre-send
  for (const ambiguousInput of [
    {
      ".id": "*j1",
      chain: "input",
      action: "jump",
      "jump-target": "custom-input",
      "in-interface": "ether1",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*j2",
      chain: "input",
      action: "jump",
      "jump-target": "custom-input",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*r1",
      chain: "input",
      action: "return",
      "in-interface": "ether1",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*m1",
      chain: "input",
      action: "accept",
      protocol: "tcp",
      "dst-port": "8291",
      "in-interface-list": "WAN",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*m2",
      chain: "input",
      action: "accept",
      protocol: "tcp",
      "dst-port": "8291",
      "src-address-list": "trusted-mgmt",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*m3",
      chain: "input",
      action: "accept",
      protocol: "tcp",
      "dst-port": "8291",
      "dst-address-type": "local",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*m4",
      chain: "input",
      action: "accept",
      protocol: "tcp",
      "dst-port": "8291",
      "connection-mark": "mgmt",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*m5",
      chain: "input",
      action: "accept",
      protocol: "tcp",
      "dst-port": "8291",
      "connection-state": "!invalid",
      disabled: "false",
      invalid: "false",
    },
  ]) {
    const sim = createSimulatedRouterOs({
      filterRules: [ambiguousInput, ...DEFCONF_SAFE_FILTER],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(dmzReq),
      (err) => err.preSend === true && err.code === "TOPOLOGY_MISMATCH",
    );
  }

  // 1d. Defconf real RB750Gr3 (inclui ICMP e dst-address=127.0.0.1 no input + ipsec-policy no forward) passa
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*1",
          chain: "input",
          action: "accept",
          "connection-state": "established,related,untracked",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*2",
          chain: "input",
          action: "drop",
          "connection-state": "invalid",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*3",
          chain: "input",
          action: "accept",
          protocol: "icmp",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*4",
          chain: "input",
          action: "accept",
          "dst-address": "127.0.0.1",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*5",
          chain: "input",
          action: "drop",
          "in-interface-list": "!LAN",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*6",
          chain: "forward",
          action: "accept",
          "ipsec-policy": "in,ipsec",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*7",
          chain: "forward",
          action: "accept",
          "ipsec-policy": "out,ipsec",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*8",
          chain: "forward",
          action: "fasttrack-connection",
          "connection-state": "established,related",
          "hw-offload": "yes",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*9",
          chain: "forward",
          action: "accept",
          "connection-state": "established,related,untracked",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*10",
          chain: "forward",
          action: "drop",
          "connection-state": "invalid",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*11",
          chain: "forward",
          action: "drop",
          "connection-state": "new",
          "connection-nat-state": "!dstnat",
          "in-interface-list": "WAN",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
  }
});

test("achado 2: dmz-mgmt-exclude usa mesmo escopo WAN da DMZ sem forcar dst-address LAN e verify valida escopo/campos/prioridade/posicao", async () => {
  // 2a. managementHost na LAN nao deve ser forcado como dst-address da exclusao em ingress WAN ether1
  {
    const sim = createSimulatedRouterOs({
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        wanAddresses: ["203.0.113.10"],
        managementHost: "192.168.112.1",
        managementPort: 443,
      },
      filterRules: [
        {
          ".id": "*70",
          chain: "input",
          action: "accept",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8291",
          disabled: "false",
          invalid: "false",
        },
        ...DEFCONF_SAFE_FILTER,
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const excl = sim.state.natRules.find(
      (r) => r.action === "accept" && r["dst-port"] === "8291",
    );
    assert.ok(excl);
    assert.equal(excl["in-interface"], "ether1");
    assert.equal(excl["dst-address"], undefined);
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
  }

  // 2b. verify rejeita exclusao com dst-address LAN/off-WAN, sem in-interface, com src-address, apos DMZ ou sombreada por dst-nat
  for (const tamperExclude of [
    (excl) => {
      excl["dst-address"] = "192.168.112.1";
    },
    (excl) => {
      delete excl["in-interface"];
      excl["dst-address"] = "203.0.113.10";
    },
    (excl) => {
      excl["src-address"] = "203.0.113.99";
    },
    (excl, state) => {
      // move exclusion AFTER dmz
      const dmzIdx = state.natRules.findIndex((r) => r.comment?.includes(":dmz:v1;"));
      const exIdx = state.natRules.indexOf(excl);
      state.natRules.splice(exIdx, 1);
      state.natRules.splice(dmzIdx + 1, 0, excl);
    },
    (_excl, state) => {
      // specific dst-nat hijacking 8291 placed ahead of exclusion
      state.natRules.unshift({
        ".id": "*hijack",
        chain: "dstnat",
        action: "dst-nat",
        protocol: "tcp",
        "in-interface": "ether1",
        "dst-port": "8291",
        "to-addresses": "192.168.112.9",
        "to-ports": "8291",
        disabled: "false",
        invalid: "false",
      });
    },
  ]) {
    const sim = createSimulatedRouterOs({
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1"],
        wanAddresses: ["203.0.113.10"],
        managementHost: "192.168.112.1",
        managementPort: 443,
      },
      filterRules: [
        {
          ".id": "*70",
          chain: "input",
          action: "accept",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8291",
          disabled: "false",
          invalid: "false",
        },
        ...DEFCONF_SAFE_FILTER,
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      verifyPollIntervalMs: 5,
      verifyMaxWaitMs: 15,
    });
    const dmzReq = {
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
    };
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
    });
    const excl = sim.state.natRules.find(
      (r) => r.action === "accept" && r["dst-port"] === "8291",
    );
    tamperExclude(excl, sim.state);
    const ver = await h.verify({
      type: "dmz",
      wan: "ether1",
      parameters: dmzReq.parameters,
      executeResult: exec,
    });
    assert.equal(ver.verified, false);
  }
});

test("achado 3: port_forward bloqueia antes de dispatched_at regra dual in-interface+dst-address e protocolo negado !udp, e verifica ambos", async () => {
  const pfParams = {
    protocol: "tcp",
    externalPort: 8443,
    internalIp: "192.168.112.20",
    internalPort: 443,
    wan: "ether1",
  };

  // 3a. Regra existente com in-interface E dst-address na mesma WAN deve bloquear ANTES de dispatched_at
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1", "203.0.113.10"],
      },
      natRules: [
        {
          ".id": "*11",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-address": "203.0.113.10",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "dual-wan-conflict-1",
        parameters: pfParams,
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "rule_conflict");
    assert.equal(harness.wasDispatched(), false);
    assert.equal(
      sim.calls.some((c) => ["PUT", "POST", "PATCH", "DELETE"].includes(c.method)),
      false,
    );
  }

  // 3b. Regra existente dual em porta diferente (80) NAO deve bloquear porta 8443, e regra em ether2+203.0.113.10 na 8443 eh disjunta de ether1
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1", "203.0.113.10"],
      },
      natRules: [
        {
          ".id": "*12",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-address": "203.0.113.10",
          "dst-port": "80",
          "to-addresses": "192.168.112.9",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*13",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether2",
          "dst-address": "203.0.113.10",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "dual-wan-disjoint-ok",
        parameters: pfParams,
      },
    });
    assert.equal(res.operation.status, "confirmed");
  }

  // 3c. Regra com protocolo negado (!udp / !icmp) sobre TCP 8443 bloqueia ANTES de dispatched_at E falha verify()
  for (const negatedProto of ["!udp", "!icmp"]) {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*14",
          chain: "dstnat",
          action: "dst-nat",
          protocol: negatedProto,
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "8443",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: `neg-proto-${negatedProto}`,
        parameters: pfParams,
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "rule_conflict");
    assert.equal(harness.wasDispatched(), false);

    // Tambem se regra !udp surgir depois de execute, verify() / reconcile deve retornar false
    const simVerify = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*14",
          chain: "dstnat",
          action: "dst-nat",
          protocol: negatedProto,
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "8443",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*15",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.20",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
          comment:
            "corz-panel:pf:v1;wan=ether1;proto=tcp;ext=8443;ip=192.168.112.20;int=443",
        },
      ],
    });
    const hVerify = createMikrotikOperations({
      request: simVerify.request,
      observeTopology: simVerify.observeTopology,
      verifyPollIntervalMs: 5,
      verifyMaxWaitMs: 15,
    });
    const rec = await hVerify.verify({
      type: "port_forward",
      wan: "ether1",
      parameters: pfParams,
      reconcile: true,
    });
    assert.equal(rec.verified, false);
  }

  // 3d. Protocolo !udp eh provadamente disjunto de UDP -> permite UDP 8443
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*16",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "!udp",
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "8443",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "neg-proto-udp-disjoint",
        parameters: { ...pfParams, protocol: "udp" },
      },
    });
    assert.equal(res.operation.status, "confirmed");
  }
});

test("achado 4: DMZ bloqueia antes de dispatched_at atras de regra ampla ou dmz_first, nao verifica como positiva e preserva excecao especifica", async () => {
  const dmzParams = { internalIp: "192.168.112.50", wan: "ether1" };
  const dmzReq = {
    type: "dmz",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: dmzParams,
  };

  // 4a. Regra ampla (catch-all sem dst-port ou 1-65535 ou !80 ou accept amplo) bloqueia antes de dispatched_at e falha verify
  for (const [label, broadRule] of [
    [
      "tcp-catchall",
      {
        ".id": "*b1",
        chain: "dstnat",
        action: "dst-nat",
        protocol: "tcp",
        "in-interface": "ether1",
        "to-addresses": "192.168.112.9",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      "to-ports-catchall",
      {
        ".id": "*b2",
        chain: "dstnat",
        action: "dst-nat",
        "in-interface": "ether1",
        "to-addresses": "192.168.112.9",
        "to-ports": "80",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      "accept-catchall",
      {
        ".id": "*b3",
        chain: "dstnat",
        action: "accept",
        "in-interface": "ether1",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      "full-range",
      {
        ".id": "*b4",
        chain: "dstnat",
        action: "dst-nat",
        protocol: "tcp",
        "in-interface": "ether1",
        "dst-port": "1-65535",
        "to-addresses": "192.168.112.9",
        disabled: "false",
        invalid: "false",
      },
    ],
    [
      "negated-port",
      {
        ".id": "*b5",
        chain: "dstnat",
        action: "dst-nat",
        protocol: "tcp",
        "in-interface": "ether1",
        "dst-port": "!80",
        "to-addresses": "192.168.112.9",
        disabled: "false",
        invalid: "false",
      },
    ],
  ]) {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [broadRule],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "dmz",
        idempotencyKey: `broad-dmz-${label}`,
        parameters: dmzParams,
      },
    });
    assert.equal(res.operation.status, "failed", `${label} deve falhar`);
    assert.equal(res.operation.result.code, "dmz_conflict");
    assert.equal(harness.wasDispatched(), false);

    // Tambem falha reconcile se DMZ estiver atras de regra ampla
    const simRec = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        broadRule,
        {
          ".id": "*dmz",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
      ],
    });
    const hRec = createMikrotikOperations({
      request: simRec.request,
      observeTopology: simRec.observeTopology,
    });
    const rec = await hRec.verify({ ...dmzReq, reconcile: true });
    assert.equal(rec.verified, false, `${label} nunca deve verificar como positiva`);
  }

  // 4b. DMZ ja existente para o mesmo IP com regra especifica apos ela (dmz_first) bloqueia DMZ ANTES de dispatched_at
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*1",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
        {
          ".id": "*2",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "80",
          "to-addresses": "192.168.112.10",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "dmz",
        idempotencyKey: "dmz-first-same-ip",
        parameters: dmzParams,
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "dmz_conflict");
    assert.equal(harness.wasDispatched(), false);
  }

  // 4c. Excecao legitima de porta especifica ANTES da DMZ (ex.: dst-port=80 ou accept dst-port=443) eh preservada
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*e1",
          chain: "dstnat",
          action: "accept",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "443",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*e2",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "80",
          "to-addresses": "192.168.112.10",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "dmz",
        idempotencyKey: "dmz-specific-exception-ok",
        parameters: dmzParams,
      },
    });
    assert.equal(res.operation.status, "confirmed");
  }
});

test("achado 5: forward rejeita accept com matchers nao comprovados, drop com negacoes e regra invalid posterior em readState e verify", async () => {
  const pfParams = {
    protocol: "tcp",
    externalPort: 8443,
    internalIp: "192.168.112.20",
    internalPort: 443,
    wan: "ether1",
  };
  const pfReq = {
    type: "port_forward",
    wan: "ether1",
    lanNetworks: ["192.168.112.0/24"],
    wanTargets: ["ether1"],
    parameters: pfParams,
  };

  // 5a. Accept com out-interface / src-port / mark / time / limit / connection-state=!invalid / protocol=!udp nao garante seguranca antes de drop all
  for (const scopedAccept of [
    {
      ".id": "*f1",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      "out-interface": "ether5",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*f2",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      "connection-mark": "allowed-nat",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*f3",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      "dst-address-type": "local",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*f4",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      limit: "5/1m,5",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*f5",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      "connection-state": "!invalid",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*f6",
      chain: "forward",
      action: "accept",
      "connection-nat-state": "dstnat",
      protocol: "!udp",
      disabled: "false",
      invalid: "false",
    },
  ]) {
    const filterRules = [
      scopedAccept,
      {
        ".id": "*drop",
        chain: "forward",
        action: "drop",
        disabled: "false",
        invalid: "false",
      },
    ];
    const sim = createSimulatedRouterOs({ filterRules });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && err.code === "PRECONDITION_FAILED",
    );

    const simVer = createSimulatedRouterOs({
      filterRules,
      natRules: [
        {
          ".id": "*ok",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.20",
          "to-ports": "443",
          disabled: "false",
          invalid: "false",
          comment:
            "corz-panel:pf:v1;wan=ether1;proto=tcp;ext=8443;ip=192.168.112.20;int=443",
        },
      ],
    });
    const hVer = createMikrotikOperations({
      request: simVer.request,
      observeTopology: simVer.observeTopology,
    });
    assert.equal(
      (await hVer.verify({ ...pfReq, reconcile: true })).verified,
      false,
    );
  }

  // 5b. Drop com connection-state=!established,!related ou protocol=!udp bloqueia pre-send e falha verify
  for (const negDrop of [
    {
      ".id": "*nd1",
      chain: "forward",
      action: "drop",
      "connection-state": "!established,!related",
      disabled: "false",
      invalid: "false",
    },
    {
      ".id": "*nd2",
      chain: "forward",
      action: "drop",
      protocol: "!udp",
      disabled: "false",
      invalid: "false",
    },
  ]) {
    const sim = createSimulatedRouterOs({ filterRules: [negDrop] });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await assert.rejects(
      () => h.readState(pfReq),
      (err) => err.preSend === true && err.code === "PRECONDITION_FAILED",
    );
  }

  // 5c. Accept valido no forward ANTES de regra invalid=true posterior deve bloquear ANTES de dispatched_at
  {
    const sim = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*ok-fwd",
          chain: "forward",
          action: "accept",
          "connection-nat-state": "dstnat",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*late-inv",
          chain: "forward",
          action: "drop",
          "in-interface": "missing-if",
          disabled: "false",
          invalid: "true",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(sim);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "trailing-invalid-forward",
        parameters: pfParams,
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "precondition_failed");
    assert.equal(harness.wasDispatched(), false);
    assert.equal(
      sim.calls.some((c) => ["PUT", "POST", "PATCH", "DELETE"].includes(c.method)),
      false,
    );
  }
});

test("cobertura extra: WAN IP exclusion scope, negadores/listas em dstnat/forward e reconcile dmz_first", async () => {
  // 1. DMZ em WAN IP usa dst-address na exclusao (sem in-interface) e verify valida escopo
  {
    const sim = createSimulatedRouterOs({
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1", "203.0.113.10"],
        managementHost: "203.0.113.10",
        managementPort: 443,
      },
      filterRules: DEFCONF_SAFE_FILTER,
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
      verifyPollIntervalMs: 5,
      verifyMaxWaitMs: 15,
    });
    const dmzReq = {
      type: "dmz",
      wan: "203.0.113.10",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1", "203.0.113.10"],
      parameters: { internalIp: "192.168.112.50", wan: "203.0.113.10" },
    };
    await h.readState(dmzReq);
    const exec = await h.execute({
      type: "dmz",
      wan: "203.0.113.10",
      parameters: dmzReq.parameters,
    });
    const excl = sim.state.natRules.find(
      (r) => r.action === "accept" && r["dst-port"] === "443",
    );
    assert.equal(excl["dst-address"], "203.0.113.10");
    assert.equal(excl["in-interface"], undefined);
    assert.equal((await h.verify({ ...dmzReq, executeResult: exec })).verified, true);
    excl["in-interface"] = "ether1";
    assert.equal((await h.verify({ ...dmzReq, executeResult: exec })).verified, false);
  }

  // 2. port_forward: negadores e listas em dstnat (conflito vs disjunção provada) e WAN IP com dual rule
  {
    const simConflict = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1", "203.0.113.10"],
      },
      natRules: [
        {
          ".id": "*neg-if",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "!ether2",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          "to-ports": "8443",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const harness = createInMemoryOperationsHarness(simConflict);
    const res = await harness.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "neg-if-overlap",
        parameters: {
          protocol: "tcp",
          externalPort: 8443,
          internalIp: "192.168.112.20",
          internalPort: 443,
          wan: "ether1",
        },
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "rule_conflict");
    assert.equal(harness.wasDispatched(), false);

    // Disjunto provado: in-interface=!ether1 para wan=ether1 e dst-address=!203.0.113.10 para wan=203.0.113.10
    const simDisjoint = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      topology: {
        lanNetworks: ["192.168.112.0/24"],
        wanTargets: ["ether1", "203.0.113.10"],
      },
      natRules: [
        {
          ".id": "*not-ether1",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "!ether1",
          "dst-port": "8443",
          "to-addresses": "192.168.112.9",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const hDisjoint = createInMemoryOperationsHarness(simDisjoint);
    const okRes = await hDisjoint.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "port_forward",
        idempotencyKey: "neg-if-disjoint-ok",
        parameters: {
          protocol: "tcp",
          externalPort: 8443,
          internalIp: "192.168.112.20",
          internalPort: 443,
          wan: "ether1",
        },
      },
    });
    assert.equal(okRes.operation.status, "confirmed");
  }

  // 3. Reconcile DMZ em ordem dmz_first retorna verified: false
  {
    const sim = createSimulatedRouterOs({
      filterRules: DEFCONF_SAFE_FILTER,
      natRules: [
        {
          ".id": "*dmz",
          chain: "dstnat",
          action: "dst-nat",
          "in-interface": "ether1",
          "to-addresses": "192.168.112.50",
          disabled: "false",
          invalid: "false",
          comment: "corz-panel:dmz:v1;wan=ether1;ip=192.168.112.50",
        },
        {
          ".id": "*after",
          chain: "dstnat",
          action: "dst-nat",
          protocol: "tcp",
          "in-interface": "ether1",
          "dst-port": "80",
          "to-addresses": "192.168.112.10",
          "to-ports": "80",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const rec = await h.verify({
      type: "dmz",
      wan: "ether1",
      lanNetworks: ["192.168.112.0/24"],
      wanTargets: ["ether1"],
      parameters: { internalIp: "192.168.112.50", wan: "ether1" },
      reconcile: true,
    });
    assert.equal(rec.verified, false);
  }

  // 4. Forward: drop com in-interface-list=LAN bloqueia, !ether1 e !new passam, e DMZ com trailing invalid=true bloqueia antes de dispatched_at
  {
    const simListDrop = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*list-drop",
          chain: "forward",
          action: "drop",
          "in-interface-list": "LAN",
          disabled: "false",
          invalid: "false",
        },
      ],
    });
    const hList = createMikrotikOperations({
      request: simListDrop.request,
      observeTopology: simListDrop.observeTopology,
    });
    await assert.rejects(
      () =>
        hList.readState({
          type: "port_forward",
          wan: "ether1",
          lanNetworks: ["192.168.112.0/24"],
          wanTargets: ["ether1"],
          parameters: {
            protocol: "tcp",
            externalPort: 8443,
            internalIp: "192.168.112.20",
            internalPort: 443,
            wan: "ether1",
          },
        }),
      (err) => err.preSend === true && err.code === "PRECONDITION_FAILED",
    );

    const simTrailingInvalidDmz = createSimulatedRouterOs({
      filterRules: [
        {
          ".id": "*ok-fwd",
          chain: "forward",
          action: "accept",
          "connection-nat-state": "dstnat",
          disabled: "false",
          invalid: "false",
        },
        {
          ".id": "*late-inv",
          chain: "forward",
          action: "drop",
          disabled: "false",
          invalid: "true",
        },
      ],
    });
    const hDmz = createInMemoryOperationsHarness(simTrailingInvalidDmz);
    const res = await hDmz.ops.execute({
      user: { id: 1, role: "admin" },
      companyId: 7,
      routerId: 42,
      body: {
        type: "dmz",
        idempotencyKey: "dmz-trailing-invalid-forward",
        parameters: { internalIp: "192.168.112.50", wan: "ether1" },
      },
    });
    assert.equal(res.operation.status, "failed");
    assert.equal(res.operation.result.code, "precondition_failed");
    assert.equal(hDmz.wasDispatched(), false);
  }
});

test("bancada: DMZ preserva a porta de gerência recebida do alvo mesmo sem filtro e sem gerência na topologia observada", async () => {
  // Reproduz a RB de bancada: WAN por interface, nenhuma regra de filtro e a
  // topologia observada sem dados de gerência. Só o alvo (IP e porta) informa
  // qual porta precisa continuar chegando ao roteador.
  const topology = {
    lanNetworks: ["10.10.10.0/24"],
    wanTargets: ["192.168.99.38", "bridge-lan", "ether2"],
  };
  const dmzReq = {
    type: "dmz",
    wan: "ether2",
    lanNetworks: topology.lanNetworks,
    wanTargets: topology.wanTargets,
    parameters: { internalIp: "10.10.10.253", wan: "ether2" },
  };

  const sim = createSimulatedRouterOs({
    natRules: [
      { ".id": "*1", chain: "srcnat", action: "masquerade", "src-address": "10.10.10.0/24", disabled: "false", invalid: "false" },
    ],
    topology,
  });
  const h = createMikrotikOperations({
    request: sim.request,
    observeTopology: sim.observeTopology,
    managementHost: "192.168.99.38",
    managementPort: 443,
  });
  await h.readState(dmzReq);
  const exec = await h.execute({ type: "dmz", wan: "ether2", parameters: dmzReq.parameters });
  const ver = await h.verify({ type: "dmz", wan: "ether2", parameters: dmzReq.parameters, executeResult: exec });
  assert.equal(ver.verified, true);

  const exclIdx = sim.state.natRules.findIndex(
    (r) =>
      r.chain === "dstnat" &&
      r.action === "accept" &&
      r.protocol === "tcp" &&
      r["dst-port"] === "443" &&
      r["in-interface"] === "ether2",
  );
  const dmzIdx = sim.state.natRules.findIndex((r) => r[".id"] === exec.ruleId);
  assert.ok(exclIdx >= 0, "a exceção da porta 443 precisa existir");
  assert.ok(exclIdx < dmzIdx, "a exceção da porta 443 precisa vir antes da DMZ");

  // Redirecionar a própria porta de gerência continua proibido.
  const pfSim = createSimulatedRouterOs({ topology });
  const pf = createMikrotikOperations({
    request: pfSim.request,
    observeTopology: pfSim.observeTopology,
    managementHost: "192.168.99.38",
    managementPort: 443,
  });
  const pfReq = {
    type: "port_forward",
    wan: "ether2",
    lanNetworks: topology.lanNetworks,
    wanTargets: topology.wanTargets,
    parameters: { protocol: "tcp", externalPort: 443, internalIp: "10.10.10.253", internalPort: 443, wan: "ether2" },
  };
  await assert.rejects(
    async () => {
      await pf.readState(pfReq);
      await pf.execute({ type: "port_forward", wan: "ether2", parameters: pfReq.parameters });
    },
    (err) => err.code === "RULE_CONFLICT" && err.preSend === true,
  );
  assert.equal(
    pfSim.calls.some((c) => c.path?.startsWith("/ip/firewall/nat") && c.method !== "GET"),
    false,
  );
});
