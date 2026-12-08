// Simulador mínimo de RouterOS (REST) para os testes de desfazer redirecionamento e DMZ.
// Reproduz a tabela NAT com `.id`, ordem de regras e `place-before`, e permite forçar
// os desvios que importam: DELETE com ACK sem efeito, renumeração de `.id` e falhas.

export const BENCH_TOPOLOGY = Object.freeze({
  lanNetworks: ["10.10.10.0/24"],
  wanTargets: ["ether2"],
});

export const MANAGEMENT_HOST = "192.168.99.38";

export function createNatSim({
  natRules = [],
  filterRules = [],
  topology = BENCH_TOPOLOGY,
  ackNoEffectOnNatDelete = false,
  onRequest = null,
} = {}) {
  let nextId = 0x100;
  const calls = [];
  const state = {
    natRules: structuredClone(natRules),
    filterRules: structuredClone(filterRules),
    topology: structuredClone(topology),
  };

  const allocId = () => `*${(nextId += 1).toString(16).toUpperCase()}`;

  async function request(method, path, { body, signal } = {}) {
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

    if (method === "GET" && path === "/ip/firewall/nat") return structuredClone(state.natRules);
    if (method === "GET" && path === "/ip/firewall/filter") return structuredClone(state.filterRules);

    if (method === "PUT" && path === "/ip/firewall/nat") {
      const record = {
        ".id": allocId(),
        disabled: "false",
        invalid: "false",
        ...structuredClone(body),
      };
      const placeBefore = record["place-before"];
      delete record["place-before"];
      const idx = placeBefore ? state.natRules.findIndex((r) => r[".id"] === placeBefore) : -1;
      if (idx >= 0) state.natRules.splice(idx, 0, record);
      else state.natRules.push(record);
      return structuredClone(record);
    }

    if (method === "DELETE" && path.startsWith("/ip/firewall/nat/")) {
      const id = decodeURIComponent(path.slice("/ip/firewall/nat/".length));
      const idx = state.natRules.findIndex((r) => r[".id"] === id);
      if (idx === -1) throw Object.assign(new Error("HTTP 404"), { status: 404 });
      if (ackNoEffectOnNatDelete) return null;
      state.natRules.splice(idx, 1);
      return null;
    }

    // Leituras de diagnóstico usadas por adapter.open().
    if (method === "GET" && path === "/system/resource") {
      return {
        version: "7.24.7 (long-term)",
        "board-name": "hEX",
        "architecture-name": "mmips",
        platform: "MikroTik",
      };
    }
    if (method === "GET" && path === "/system/routerboard") {
      return { routerboard: "true", model: "RB750Gr3" };
    }
    if (method === "GET" && path === "/system/identity") return { name: "MikroTik-Bancada" };
    if (method === "GET" && path === "/interface") {
      return [
        { ".id": "*1", name: "ether2", type: "ether", running: "true", disabled: "false" },
        { ".id": "*2", name: "bridge-lan", type: "bridge", running: "true", disabled: "false" },
      ];
    }
    if (method === "GET" && path === "/ip/address") {
      return [
        { ".id": "*1", address: "192.168.99.38/24", interface: "ether2", disabled: "false", invalid: "false" },
        { ".id": "*2", address: "10.10.10.1/24", interface: "bridge-lan", disabled: "false", invalid: "false" },
      ];
    }

    throw Object.assign(new Error(`Inesperado ${method} ${path}`), { status: 404 });
  }

  async function observeTopology({ signal } = {}) {
    if (signal?.aborted) throw Object.assign(new Error("Aborted"), { name: "AbortError" });
    calls.push({ method: "OBSERVE_TOPOLOGY" });
    return structuredClone(state.topology);
  }

  const writes = () => calls.filter((c) => ["PUT", "POST", "PATCH", "DELETE"].includes(c.method));
  const deletes = () => calls.filter((c) => c.method === "DELETE");

  return { state, calls, request, observeTopology, writes, deletes };
}

// Regras exatamente como o painel as cria (comentário `corz-panel:` + campos).
export function managedPortForwardRule({
  id = "*A1",
  wan = "ether2",
  protocol = "tcp",
  externalPort = 18080,
  internalIp = "10.10.10.253",
  internalPort = 8080,
  overrides = {},
} = {}) {
  return {
    ".id": id,
    chain: "dstnat",
    action: "dst-nat",
    protocol,
    "in-interface": wan,
    "dst-port": String(externalPort),
    "to-addresses": internalIp,
    "to-ports": String(internalPort),
    comment: `corz-panel:pf:v1;wan=${encodeURIComponent(wan)};proto=${protocol};ext=${externalPort};ip=${internalIp};int=${internalPort}`,
    disabled: "false",
    invalid: "false",
    ...overrides,
  };
}

export function managedDmzRule({
  id = "*B1",
  wan = "ether2",
  internalIp = "10.10.10.253",
  overrides = {},
} = {}) {
  return {
    ".id": id,
    chain: "dstnat",
    action: "dst-nat",
    "in-interface": wan,
    "to-addresses": internalIp,
    comment: `corz-panel:dmz:v1;wan=${encodeURIComponent(wan)};ip=${internalIp}`,
    disabled: "false",
    invalid: "false",
    ...overrides,
  };
}

export function managedMgmtExcludeRule({
  id = "*C1",
  wan = "ether2",
  port = 443,
  overrides = {},
} = {}) {
  return {
    ".id": id,
    chain: "dstnat",
    action: "accept",
    protocol: "tcp",
    "in-interface": wan,
    "dst-port": String(port),
    comment: `corz-panel:dmz-mgmt-exclude:v1;wan=${encodeURIComponent(wan)};port=${port};host=`,
    disabled: "false",
    invalid: "false",
    ...overrides,
  };
}

export const MASQUERADE_RULE = Object.freeze({
  ".id": "*10",
  chain: "srcnat",
  action: "masquerade",
  "src-address": "10.10.10.0/24",
  disabled: "false",
  invalid: "false",
});
