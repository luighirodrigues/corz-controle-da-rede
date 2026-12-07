import test from "node:test";
import assert from "node:assert/strict";
import { createMikrotikOperations } from "../server/routers/adapters/mikrotik-routeros-operations.mjs";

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
  delete404Ids = new Set(),
  invalidFlipsAfterReads = 0,
  ignorePlaceBefore = false,
  onRequest = null,
} = {}) {
  let nextId = 100;
  const calls = [];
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
      return structuredClone(state.connections);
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

test("conntrack_clear: snapshot em readState, DELETE individual com id+tupla, IDs reciclados, ACK sem efeito e sem confirmação na reconciliação", async () => {
  // 1. Happy path + immediate new connection appearing before verify
  {
    const sim = createSimulatedRouterOs({
      connections: [
        {
          ".id": "*1",
          protocol: "tcp",
          "src-address": "192.168.112.10:50001",
          "dst-address": "1.1.1.1:443",
          "reply-src-address": "1.1.1.1:443",
          "reply-dst-address": "203.0.113.2:50001",
        },
        {
          ".id": "*2",
          protocol: "udp",
          "src-address": "192.168.112.11:50002",
          "dst-address": "8.8.8.8:53",
          "reply-src-address": "8.8.8.8:53",
          "reply-dst-address": "203.0.113.2:50002",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    const exec = await h.execute({ type: "conntrack_clear", parameters: {} });
    assert.equal(exec.clearedCount, 2);

    // No global remove POST; only individual DELETEs
    const writeCalls = sim.calls.filter((c) => c.method !== "GET");
    assert.deepEqual(
      writeCalls.map((c) => `${c.method} ${c.path}`),
      ["DELETE /ip/firewall/connection/*1", "DELETE /ip/firewall/connection/*2"],
    );

    // New connection arrives immediately before verify
    sim.state.connections.push({
      ".id": "*1", // recycled ID, different tuple!
      protocol: "tcp",
      "src-address": "192.168.112.99:60000",
      "dst-address": "9.9.9.9:443",
      "reply-src-address": "9.9.9.9:443",
      "reply-dst-address": "203.0.113.2:60000",
    });
    const ver = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
    assert.equal(ver.clearedCount, 2);
  }

  // 2. Recycled ID between readState and execute -> MUST NOT delete recycled entry!
  {
    const sim = createSimulatedRouterOs({
      connections: [
        {
          ".id": "*a",
          protocol: "tcp",
          "src-address": "192.168.112.10:1111",
          "dst-address": "1.1.1.1:80",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });

    // Before execute, *a expired and was recycled for a DIFFERENT tuple!
    sim.state.connections = [
      {
        ".id": "*a",
        protocol: "tcp",
        "src-address": "192.168.112.77:2222",
        "dst-address": "8.8.4.4:443",
      },
    ];
    const exec = await h.execute({ type: "conntrack_clear", parameters: {} });
    assert.equal(exec.clearedCount, 0);
    assert.equal(
      sim.calls.some((c) => c.method === "DELETE"),
      false,
    );
    assert.equal(sim.state.connections.length, 1);
    const ver = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
  }

  // 3. Same tuple moved to a different ID -> execute skips delete, verify detects tuple still alive -> verified: false
  {
    const sim = createSimulatedRouterOs({
      connections: [
        {
          ".id": "*a",
          protocol: "tcp",
          "src-address": "192.168.112.10:1111",
          "dst-address": "1.1.1.1:80",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    sim.state.connections = [
      {
        ".id": "*b",
        protocol: "tcp",
        "src-address": "192.168.112.10:1111",
        "dst-address": "1.1.1.1:80",
      },
    ];
    const exec = await h.execute({ type: "conntrack_clear", parameters: {} });
    assert.equal(exec.clearedCount, 0);
    const ver = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      executeResult: exec,
    });
    assert.equal(ver.verified, false);
  }

  // 4. ACK sem efeito on DELETE (204 returned, tuple still present) -> verified: false & NO re-send
  {
    const sim = createSimulatedRouterOs({
      ackNoEffectOnDelete: true,
      connections: [
        {
          ".id": "*c",
          protocol: "udp",
          "src-address": "192.168.112.15:3333",
          "dst-address": "8.8.8.8:53",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    const exec = await h.execute({ type: "conntrack_clear", parameters: {} });
    const deleteCallsBeforeVerify = sim.calls.filter((c) => c.method === "DELETE").length;
    assert.equal(deleteCallsBeforeVerify, 1);
    const ver = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      executeResult: exec,
    });
    assert.equal(ver.verified, false);
    assert.equal(
      sim.calls.filter((c) => c.method === "DELETE").length,
      deleteCallsBeforeVerify,
    );
  }

  // 5. 404 on DELETE when entry expired just before DELETE, tuple gone on verify -> verified: true, clearedCount: 0
  {
    const sim = createSimulatedRouterOs({
      delete404Ids: new Set(["*d"]),
      connections: [
        {
          ".id": "*d",
          protocol: "tcp",
          "src-address": "192.168.112.15:4444",
          "dst-address": "1.1.1.1:443",
        },
      ],
    });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    await h.readState({ type: "conntrack_clear", parameters: {} });
    const exec = await h.execute({ type: "conntrack_clear", parameters: {} });
    assert.equal(exec.clearedCount, 0);
    // Simulate entry actually gone when verify runs
    sim.state.connections = [];
    const ver = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      executeResult: exec,
    });
    assert.equal(ver.verified, true);
  }

  // 6. Reconciliation MUST NEVER confirm conntrack_clear even when table is empty
  {
    const sim = createSimulatedRouterOs({ connections: [] });
    const h = createMikrotikOperations({
      request: sim.request,
      observeTopology: sim.observeTopology,
    });
    const rec = await h.verify({
      type: "conntrack_clear",
      parameters: {},
      reconcile: true,
    });
    assert.equal(rec.verified, false);
  }
});

test("sem preSend após possível escrita, timeout e reconciliação somente com prova atribuível", async () => {
  // 1. Timeout/500 during DELETE after possible write MUST NOT set preSend: true
  {
    const sim = createSimulatedRouterOs({
      connections: [
        {
          ".id": "*1",
          protocol: "tcp",
          "src-address": "192.168.112.10:5000",
          "dst-address": "1.1.1.1:80",
        },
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
        {
          ".id": "*1",
          protocol: "tcp",
          "src-address": "192.168.112.10:5000",
          "dst-address": "1.1.1.1:80",
        },
        {
          ".id": "*2",
          protocol: "tcp",
          "src-address": "192.168.112.11:5001",
          "dst-address": "1.1.1.1:443",
        },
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
