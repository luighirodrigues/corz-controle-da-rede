const clone = (value) => JSON.parse(JSON.stringify(value));
export const pretty = (value) => JSON.stringify(value, null, 2).replace(/\n/g, "\r\n");
const OK = { reply: "\r\n" };
const UNRECOGNIZED = {
  reply: "               ^\r\nError: Unrecognized command found at '^' position.\r\n",
};
const WRONG_PARAMETER = { reply: "   ^\r\nError: Wrong parameter found at '^' position.\r\n" };
const CONFLICT = {
  reply: `${pretty({
    "ietf-netconf:rpc-error": {
      "error-type": "application",
      "error-tag": "operation-failed",
      "error-message": "Nat server configuration is in conflict.",
    },
  })}\r\n`,
};
export const ROUTER_LAN_IP = "192.168.112.1";

const portsOf = (rule) => {
  const start = rule["global-port"]?.["start-port"];
  return start ? [start, rule["global-port"]["end-port"] ?? start] : null;
};

function overlaps(a, b) {
  if (a.global?.["interface-name"] !== b.global?.["interface-name"]) return false;
  const [pa, pb] = [portsOf(a), portsOf(b)];
  if (!pa !== !pb) return false;
  if (!pa) return true;
  return a.protocol === b.protocol && pa[0] <= pb[1] && pb[0] <= pa[1];
}

/**
 * Estado de um AR280 compartilhado entre sessões, como medido no equipamento: uma só edição
 * pendente (`candidate`), `commit` tudo ou nada, nome repetido sobrescreve, remover o que não
 * existe não dá erro, e a gerência pela WAN cai se uma regra levar a porta 22 para a LAN.
 * `faults[comando]`: "hang" (sem resposta), "drop" (cai sem executar), "drop-after" (executa
 * e cai sem responder) ou o texto de uma resposta.
 * Ligar ou desligar a DMZ faz o equipamento perder as conexões abertas sem perceber: a vaga
 * delas fica presa (`stuckUsers`) por uns 5 minutos. Logins pela página web contam junto.
 */
export const MAX_USERS = 8;
export function createHuaweiDevice({ mappings = [], sessions = [], upnp = null, wan = "GE0/0/4" } = {}) {
  const device = {
    running: clone(mappings),
    candidate: clone(mappings),
    startup: clone(mappings),
    // Configuração alheia ao NAT, para simular a edição de outra pessoa.
    other: { running: "a", candidate: "a", startup: "a" },
    sessions: clone(sessions),
    upnp,
    saves: 0,
    commits: 0,
    faults: {},
    clients: new Set(),
    stuckUsers: 0,
    // Quantas das próximas conexões caem durante o login.
    resetLogins: 0,
    // Quantas das próximas limpezas são feitas sem que a resposta volte (visto com DMZ ativa).
    silentResets: 0,
    // Quantos dos próximos `commit` valem sem que a resposta volte nem a conexão caia.
    silentCommits: 0,
    onReset: null,
    // Chamado depois que a contagem de conexões é respondida.
    onCount: null,
    onCommit: null,
    managementReachable() {
      const onWan = device.running.filter((rule) => rule.global?.["interface-name"] === wan);
      const specific = onWan.find((rule) => {
        const ports = portsOf(rule);
        return rule.protocol === "tcp" && ports && ports[0] <= 22 && ports[1] >= 22;
      });
      const rule = specific ?? onWan.find((item) => !item.protocol && !portsOf(item));
      return !rule || rule.inside["start-ip"] === ROUTER_LAN_IP;
    },
    config(source) {
      return {
        "ietf-netconf:data": {
          "huawei-system:system": { marker: device.other[source] },
          ...(device[source].length > 0
            ? {
                "huawei-nat-server:nat-server": {
                  "server-mappings": { "server-mapping": device[source] },
                },
              }
            : {}),
        },
      };
    },
  };
  return device;
}

// Interpretador da MDCLI de uma sessão: run(linha) devolve { reply, question, dropAll }.
export function createHuaweiCli(device) {
  let mode = "home";
  let path = [];
  let rpc = null;
  let rule = null;
  let dirty = false;
  let asking = false;

  function copy(from, to) {
    device[to] = clone(device[from]);
    device.other[to] = device.other[from];
  }

  function home(command) {
    const list = (key, items) => (items?.length ? { reply: pretty({ [key]: items }) } : OK);
    switch (command) {
      case "save":
        asking = true;
        return {
          question:
            "Warning: The current configuration will be saved to the startup configuration database. Continue? [Y(yes)/N(no)]:",
        };
      case "edit-config":
        mode = "edit";
        dirty = false;
        return OK;
      case "get-config":
      case "ipv4-session-verbose":
      case "reset-ipv4-session":
        mode = "rpc";
        rpc = { name: command, source: null, limit: 100 };
        path = [command];
        return OK;
      case "display nat-server/server-mappings":
        return list("server-mapping", device.running);
      case "display aaa/alive-user-qrys":
        return list(
          "alive-user-qry",
          Array.from({ length: device.clients.size + device.stuckUsers }, (_, i) => ({ "user-id": i })),
        );
      case "display upnp/port-mappings":
        return list("port-mapping", device.upnp);
      case "display sec-session-mgmt/session-statistics": {
        const count = String(device.sessions.length);
        device.onCount?.(device);
        return { reply: pretty({ "ipv4-session": count, "ipv4-max-session": "221" }) };
      }
      default:
        return UNRECOGNIZED;
    }
  }

  function emit() {
    const { name, source, limit } = rpc;
    mode = "home";
    path = [];
    if (name === "get-config") return { reply: pretty(device.config(source)) };
    if (name === "reset-ipv4-session") {
      device.sessions.splice(0, limit);
      device.onReset?.(device);
      return { ...OK, silent: device.silentResets-- > 0 };
    }
    const list = device.sessions.slice(0, limit);
    if (list.length === 0) return OK;
    return {
      reply: pretty({
        "huawei-sec-session-mgmt:ipv4-session-verbose": {
          "ipv4-session-infos": { "ipv4-session-info": list },
        },
      }),
    };
  }

  function call(command) {
    if (command === "emit") return emit();
    if (["source", "query-condition"].includes(command)) path.push(command);
    else if (/^(candidate|running|startup) \[null\]$/.test(command)) rpc.source = command.split(" ")[0];
    else if (/^session-number \d+$/.test(command)) {
      const value = Number(command.split(" ")[1]);
      if (value > 1000) return WRONG_PARAMETER;
      rpc.limit = value;
    } else return UNRECOGNIZED;
    return OK;
  }

  function commit() {
    const pending = device.candidate;
    if (pending.some((a, i) => pending.slice(i + 1).some((b) => overlaps(a, b)))) return CONFLICT;
    const takesAll = () => device.running.some((item) => !portsOf(item));
    const before = [takesAll(), device.managementReachable()];
    copy("candidate", "running");
    device.commits += 1;
    device.onCommit?.();
    dirty = false;
    const after = [takesAll(), device.managementReachable()];
    const dropAll = before.join() !== after.join();
    return device.silentCommits-- > 0 ? { ...OK, silent: true } : { ...OK, dropAll };
  }

  function edit(command) {
    const [word, ...rest] = command.split(" ");
    const value = rest.join(" ");
    const drop = (name) => {
      device.candidate = device.candidate.filter((item) => item.name !== name);
      dirty = true;
    };
    if (command === "commit") return commit();
    if (command === "discard") {
      copy("running", "candidate");
      dirty = false;
    } else if (command === "nat-server server-mappings") path = ["nat-server", "server-mappings"];
    else if (command === "quit") path.pop();
    else if (word === "server-mapping" && path.length === 2) {
      const name = value.replace(/^name /, "");
      drop(name);
      rule = { name, "reverse-enable": true };
      device.candidate.push(rule);
      path.push(`server-mapping[name="${name}"]`);
    } else if (word === "remove" && path.length === 2) drop(value.match(/\[name="(.+)"\]$/)[1]);
    else if (word === "protocol") rule.protocol = value;
    else if (word === "reverse-enable") rule["reverse-enable"] = value === "true";
    else if (["global", "inside", "global-port", "inside-port"].includes(command)) path.push(command);
    else if (["interface-name", "start-ip"].includes(word)) rule[path.at(-1)] = { [word]: value };
    else if (word === "start-port") rule[path.at(-1)] = { [word]: Number(value) };
    else return UNRECOGNIZED;
    return OK;
  }

  return {
    prompt() {
      const mark = { home: "", edit: dirty ? "*(gl)" : "(gl)", rpc: "(x)" }[mode];
      return `[${mark}admin@HUAWEI]${path.length > 0 ? `/${path.join("/")}` : ""}`;
    },
    run(command) {
      if (asking) {
        asking = false;
        if (command !== "y") return OK;
        copy("running", "startup");
        device.saves += 1;
        return { reply: "Info: Save the configuration successfully.\r\n" };
      }
      if (command === "return") {
        if (mode === "edit" && dirty) {
          return { question: "Uncommitted configurations found. Commit? [Y(yes)/N(no)/C(cancel)]:" };
        }
        mode = "home";
        path = [];
        return OK;
      }
      if (mode === "home") return home(command);
      return mode === "edit" ? edit(command) : call(command);
    },
  };
}
