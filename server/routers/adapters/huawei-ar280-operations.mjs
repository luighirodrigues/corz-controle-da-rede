import { canonicalJsonEqual, parseIpAddress } from "../operation-validation.mjs";

// Ações do painel no Huawei AR280, medidas na bancada em V600R026C00SPC100B529.
// Fatos que moldam este módulo (detalhes em docs/operacao-roteadores.md):
// - a edição pendente ("candidate") é uma só para todas as sessões: gravar a nossa gravaria
//   também a dos outros, e descartar apagaria a deles. Por isso ela é conferida antes;
// - `commit` é tudo ou nada e não tem prazo de confirmação. Só ele muda o equipamento;
// - gravar com o mesmo nome sobrescreve sem avisar e remover o que não existe não dá erro:
//   só a leitura prova o resultado;
// - a DMZ total levaria também SSH e web. As exceções entram no mesmo `commit`, e a sessão
//   aberta cai logo depois: a conferência é sempre em sessão nova;
// - a limpeza de conexões aceita no máximo 1000 por chamada.
const NAME_PREFIX = "corz-panel:";
const MANAGEMENT_PORTS = [22, 80, 443];
const SLOW_COMMAND_MS = 10000;
const CLEANUP_MS = 6000;
const CONFIG_MAX_BYTES = 2 * 1024 * 1024;
const SESSIONS_PER_CALL = 1000;
const MAX_CLEAR_CALLS = 8;
// Ligar ou desligar a DMZ, e limpar conexões com ela ativa, pode matar a conexão do painel sem
// aviso: nem resposta, nem queda. Medido: `commit` responde em 0,3 s, a limpeza de 2055 conexões
// em 0,96 s e a gravação em 2,1 s. Passou disso, a conferência segue em sessão nova.
const LOST_REPLY_MS = 3000;
const SAVE_REPLY_MS = 3500;
const SESSION_SAMPLE = 200;
// SSH e página web dividem o mesmo limite de usuários conectados.
const MAX_CONNECTED_USERS = 8;
const RECONNECT_ATTEMPTS = 3;
const RECONNECT_WAIT_MS = 500;
const RETRYABLE_CODES = new Set(["DEVICE_BUSY", "CONNECTION_ERROR", "NO_ROUTE", "ERROR"]);
const CONNTRACK_POLL_MS = 400;
const CONNTRACK_WAIT_MS = 2500;
const DEVICE_WAN = /^[A-Za-z][A-Za-z0-9/.-]{0,62}$/;

const isPlainObject = (value) => Boolean(value) && typeof value === "object" && !Array.isArray(value);
const isPort = (value) => Number.isInteger(value) && value >= 1 && value <= 65535;
const ipv4 = (value) => {
  const parsed = parseIpAddress(value);
  return parsed?.family === 4 ? parsed.normalized : null;
};

function opError(code, message, preSend = true, cause = undefined) {
  return Object.assign(new Error(message, { cause }), { code, preSend });
}

// Depois do envio, nenhuma falha pode ser relatada como "nada foi enviado".
async function afterSend(work) {
  try {
    return await work();
  } catch (error) {
    throw opError(
      error?.code === "TIMEOUT" ? "TIMEOUT" : "CONNECTION_ERROR",
      error?.message ?? "Falha após o envio.",
      false,
      error,
    );
  }
}

// "/" vira "_" para caber no nome da regra. Nome de interface não tem "_": não há colisão.
const wanKey = (wan) => wan.replaceAll("/", "_");
const portForwardName = ({ wan, protocol, externalPort }) =>
  `${NAME_PREFIX}pf:v1;${wanKey(wan)};${protocol};${externalPort}`;
const dmzName = (wan) => `${NAME_PREFIX}dmz:v1;${wanKey(wan)}`;
const exceptionName = (wan, port) => `${NAME_PREFIX}dmz-mgmt:v1;${wanKey(wan)};${port}`;

function buildMapping({ name, wan, internalIp, protocol, externalPort, internalPort }) {
  return {
    name,
    ...(protocol ? { protocol } : {}),
    "reverse-enable": false,
    global: { "interface-name": wan },
    ...(externalPort ? { "global-port": { "start-port": externalPort } } : {}),
    inside: { "start-ip": internalIp },
    ...(internalPort ? { "inside-port": { "start-port": internalPort } } : {}),
  };
}

const portForwardMapping = (rule) => buildMapping({ ...rule, name: portForwardName(rule) });
const dmzMapping = ({ wan, internalIp }) => buildMapping({ name: dmzName(wan), wan, internalIp });
const exceptionMapping = ({ wan, port, routerIp }) =>
  buildMapping({
    name: exceptionName(wan, port),
    wan,
    internalIp: routerIp,
    protocol: "tcp",
    externalPort: port,
    internalPort: port,
  });

function mappingCommands(mapping) {
  const block = (name, line) => [name, line, "quit"];
  return [
    `server-mapping name ${mapping.name}`,
    ...(mapping.protocol ? [`protocol ${mapping.protocol}`] : []),
    ...block("global", `interface-name ${mapping.global["interface-name"]}`),
    ...(mapping["global-port"]
      ? block("global-port", `start-port ${mapping["global-port"]["start-port"]}`)
      : []),
    ...block("inside", `start-ip ${mapping.inside["start-ip"]}`),
    ...(mapping["inside-port"]
      ? block("inside-port", `start-port ${mapping["inside-port"]["start-port"]}`)
      : []),
    "reverse-enable false",
    "quit",
  ];
}

function requireMappings(value) {
  if (value === null || value === undefined) return [];
  const ok =
    Array.isArray(value) && value.every((item) => isPlainObject(item) && typeof item.name === "string");
  if (!ok) throw opError("PRECONDITION_FAILED", "Tabela NAT do equipamento fora do formato esperado.");
  return value;
}

const mappingsOf = (config) =>
  requireMappings(
    config?.["ietf-netconf:data"]?.["huawei-nat-server:nat-server"]?.["server-mappings"]?.[
      "server-mapping"
    ],
  );

// Configuração sem as regras do painel: o que sobra pertence a outras pessoas.
function withoutPanelRules(config) {
  const data = { ...config?.["ietf-netconf:data"] };
  const others = mappingsOf(config).filter((item) => !item.name.startsWith(NAME_PREFIX));
  delete data["huawei-nat-server:nat-server"];
  return { data, others };
}

const findExact = (mappings, expected) =>
  mappings.some((item) => item.name === expected.name && canonicalJsonEqual(item, expected));

function describe(mapping) {
  const wan = mapping.global?.["interface-name"] ?? null;
  const start = mapping["global-port"]?.["start-port"] ?? null;
  return {
    wan,
    protocol: mapping.protocol ?? null,
    start,
    end: mapping["global-port"]?.["end-port"] ?? start,
    internalIp: ipv4(mapping.inside?.["start-ip"]),
    internalPort: mapping["inside-port"]?.["start-port"] ?? null,
  };
}

const occupiesPort = (entry, { wan, protocol, externalPort }) =>
  (entry.wan === null || entry.wan === wan) &&
  (entry.protocol === protocol || !["tcp", "udp"].includes(entry.protocol)) &&
  (entry.allPorts === true ||
    entry.externalPort === externalPort ||
    (externalPort >= entry.externalPortStart && externalPort <= entry.externalPortEnd));

// Regra do painel só é reconhecida quando o nome e todos os campos são os que ele gravaria.
function classifyManaged(mapping) {
  const { wan, protocol, start, internalIp, internalPort } = describe(mapping);
  if (typeof wan !== "string" || !DEVICE_WAN.test(wan) || !internalIp) return null;
  if (["tcp", "udp"].includes(protocol) && isPort(start) && isPort(internalPort)) {
    const rule = { wan, protocol, externalPort: start, internalIp, internalPort };
    if (canonicalJsonEqual(mapping, portForwardMapping(rule))) return { kind: "pf", ...rule };
    const exception = exceptionMapping({ wan, port: start, routerIp: internalIp });
    if (canonicalJsonEqual(mapping, exception)) return { kind: "exception", wan, port: start };
    return null;
  }
  if (canonicalJsonEqual(mapping, dmzMapping({ wan, internalIp }))) {
    return { kind: "dmz", wan, internalIp };
  }
  return null;
}

export function listPanelRules(mappings, wanTargets) {
  const portForwards = [];
  const dmz = [];
  let divergent = 0;
  for (const mapping of mappings) {
    if (!mapping.name.startsWith(NAME_PREFIX)) continue;
    const managed = classifyManaged(mapping);
    if (managed?.kind === "exception") continue;
    if (!managed || !wanTargets.includes(managed.wan)) {
      divergent += 1;
      continue;
    }
    const { kind, ...rule } = managed;
    if (kind === "pf") portForwards.push(rule);
    else dmz.push({ internalIp: rule.internalIp, wan: rule.wan });
  }
  portForwards.sort(
    (a, b) =>
      a.wan.localeCompare(b.wan) ||
      a.protocol.localeCompare(b.protocol) ||
      a.externalPort - b.externalPort,
  );
  dmz.sort((a, b) => a.wan.localeCompare(b.wan));
  return { portForwards, dmz, divergent };
}

const sessionKey = (item) =>
  [
    "session-index",
    "protocol",
    "source-ipv4",
    "source-port",
    "dest-ipv4",
    "dest-port",
    "source-nat-ipv4",
    "source-nat-port",
    "dest-nat-ipv4",
    "dest-nat-port",
  ]
    .map((field) => item?.[field] ?? "")
    .join("|");

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(opError("TIMEOUT", "Operação cancelada por tempo limite.", false));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    if (signal?.aborted) return onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function createHuaweiOperations({ session: firstSession, openSession, observeTopology, managementPort }) {
  let session = firstSession;
  let plan = null;
  let conntrack = null;

  const managementPorts = [...new Set([...MANAGEMENT_PORTS, managementPort])]
    .filter(isPort)
    .sort((a, b) => a - b);

  async function reconnect(signal) {
    session.close();
    session = await openSession({ signal });
  }

  async function readMappings(signal) {
    const json = await session.read("display nat-server/server-mappings", { signal });
    if (json !== null && !Array.isArray(json?.["server-mapping"])) {
      throw opError("PRECONDITION_FAILED", "Tabela NAT do equipamento fora do formato esperado.");
    }
    return requireMappings(json?.["server-mapping"]);
  }

  async function runInHome(lines, options) {
    const result = await session.run(lines, options);
    if (!result.home) await session.run(["return"], { signal: options.signal });
    return result.bodies.at(-1);
  }

  async function readConfig(source, signal) {
    const body = await runInHome(["get-config", "source", `${source} [null]`, "emit"], {
      signal,
      maxBytes: CONFIG_MAX_BYTES,
      limitMs: SLOW_COMMAND_MS,
    });
    let config = null;
    try {
      config = JSON.parse(body);
    } catch {}
    if (!isPlainObject(config?.["ietf-netconf:data"])) {
      throw opError("PRECONDITION_FAILED", "Configuração do equipamento fora do formato esperado.");
    }
    return config;
  }

  // "none": nada pendente. "panel": sobra de uma operação do próprio painel que caiu antes
  // do `commit`; pode ser descartada. Qualquer outra diferença é de outra pessoa.
  async function pendingEdit(signal) {
    const running = await readConfig("running", signal);
    const candidate = await readConfig("candidate", signal);
    if (canonicalJsonEqual(running, candidate)) return "none";
    return canonicalJsonEqual(withoutPanelRules(running), withoutPanelRules(candidate))
      ? "panel"
      : "foreign";
  }

  async function readUpnp(signal) {
    const json = await session.read("display upnp/port-mappings", { signal });
    const list = json?.["port-mapping"];
    if (json !== null && !Array.isArray(list)) {
      throw opError("PRECONDITION_FAILED", "Tabela UPnP do equipamento fora do formato esperado.");
    }
    return (list ?? []).map((item) => {
      const externalPort = Number(item?.["external-port"]);
      return {
        protocol: String(item?.protocol ?? "unknown").toLowerCase(),
        ...(isPort(externalPort) ? { externalPort } : { allPorts: true }),
        wan: null,
      };
    });
  }

  // Ligar ou desligar a DMZ (e, com ela ativa, às vezes limpar as conexões) faz o equipamento
  // perder esta conexão sem perceber. A vaga dela só volta depois de 5 a 7 minutos (nem "exit"
  // junto do `commit` evita), e é preciso haver outra para reconectar e conferir.
  async function requireFreeSession(signal) {
    const users = (await session.read("display aaa/alive-user-qrys", { signal }))?.["alive-user-qry"];
    if (!Array.isArray(users)) {
      throw opError("PRECONDITION_FAILED", "Lista de usuários conectados fora do formato esperado.");
    }
    if (users.length >= MAX_CONNECTED_USERS) {
      throw opError("DEVICE_BUSY", "Não há sessão livre no equipamento para conferir a alteração.");
    }
  }

  function requireWan(req, topology) {
    const wan = req?.wan ?? req?.parameters?.wan;
    if (typeof wan !== "string" || !DEVICE_WAN.test(wan) || !topology.wanTargets.includes(wan)) {
      throw opError("TOPOLOGY_MISMATCH", "WAN não observada no equipamento.");
    }
    return wan;
  }

  // Exceções da DMZ apontam para o próprio roteador, no IP da LAN em que está o destino.
  function requireRouterIp(internalIp, topology) {
    const target = parseIpAddress(internalIp);
    const lan = topology.lanAddresses.find(
      ({ network }) => target?.family === 4 && (target.value & network.mask) === network.network,
    );
    if (!lan || lan.ip === internalIp) {
      throw opError("TOPOLOGY_MISMATCH", "IP interno fora das redes LAN observadas.");
    }
    return lan.ip;
  }

  function dmzEntries(mappings, { wan, internalIp, exceptions }) {
    const entries = [];
    const wanted = new Map(exceptions.map((item) => [item.name, item]));
    for (const mapping of mappings) {
      const rule = describe(mapping);
      const sameWan = rule.wan === null || rule.wan === wan;
      if (rule.protocol === null && rule.start === null) {
        const own =
          canonicalJsonEqual(mapping, dmzMapping({ wan, internalIp: rule.internalIp ?? "" })) &&
          exceptions.every((item) => findExact(mappings, item));
        const entry = { enabled: true, internalIp: rule.internalIp, wan: rule.wan };
        if (sameWan && !own) entries.unshift({ ...entry, conflict: true });
        else entries.push(entry);
        continue;
      }
      if (!sameWan) continue;
      // Uma regra em porta de gerência impede a exceção, e sem ela a DMZ derruba o acesso.
      const expected = wanted.get(mapping.name);
      const blocks =
        rule.protocol !== "udp" &&
        managementPorts.some((port) => rule.start === null || (port >= rule.start && port <= rule.end));
      if (expected ? !canonicalJsonEqual(mapping, expected) : blocks) {
        entries.unshift({ enabled: true, internalIp, wan, conflict: true });
      }
    }
    return entries;
  }

  async function readNatState(req, signal) {
    plan = null;
    const topology = await observeTopology({ session, signal });
    if (topology.incomplete) {
      throw opError("TOPOLOGY_MISMATCH", "Topologia observada incompleta.");
    }
    const wan = requireWan(req, topology);
    const internalIp = ipv4(req.parameters?.internalIp);
    const routerIp = requireRouterIp(internalIp, topology);
    const mappings = await readMappings(signal);
    const params = { ...req.parameters, internalIp, wan };
    if (
      req.type === "port_forward" &&
      params.protocol === "tcp" &&
      managementPorts.includes(params.externalPort)
    ) {
      throw opError("MANAGEMENT_PORT", "Porta usada para gerenciar o próprio roteador.");
    }
    const exceptions = managementPorts.map((port) => exceptionMapping({ wan, port, routerIp }));
    const rule = req.type.startsWith("dmz") ? dmzMapping(params) : portForwardMapping(params);
    const state = { lanNetworks: topology.lanNetworks, wanTargets: topology.wanTargets };

    if (req.type === "port_forward") {
      const upnp = await readUpnp(signal);
      state.portForwards = [
        ...upnp,
        ...mappings.map(describe).flatMap((item) =>
          item.protocol === null && item.start === null
            ? []
            : [
                {
                  protocol: item.protocol ?? "any",
                  wan: item.wan,
                  ...(item.start === null
                    ? { allPorts: true }
                    : { externalPortStart: item.start, externalPortEnd: item.end }),
                },
              ],
        ),
      ];
      state.dmz = dmzEntries(mappings, { wan, internalIp, exceptions }).map(
        ({ conflict: _conflict, ...entry }) => entry,
      );
      // Medido na bancada: com DMZ ativa, a regra de porta específica vence.
      state.portForwardPrecedenceVerified = true;
      if (mappings.some((item) => item.name === rule.name)) {
        state.portForwards.push({ protocol: params.protocol, externalPort: params.externalPort, wan });
      }
    } else if (req.type === "dmz") {
      state.dmz = dmzEntries(mappings, { wan, internalIp, exceptions });
    } else if (findExact(mappings, rule)) {
      const ownExceptions = mappings
        .map((item) => ({ name: item.name, managed: classifyManaged(item) }))
        .filter(({ managed }) => managed?.kind === "exception" && managed.wan === wan);
      state.removal = {
        snapshot: {
          ...params,
          comment: rule.name,
          ruleId: null,
          ...(req.type === "dmz_remove"
            ? {
                managementExceptions: ownExceptions.map(({ name, managed }) => ({
                  port: managed.port,
                  comment: name,
                })),
              }
            : {}),
        },
      };
    }

    // O orquestrador também recusa conflito. A checagem se repete aqui para que nenhuma outra
    // chamada ao adaptador passe sem ela.
    const conflict =
      req.type === "port_forward"
        ? state.portForwards.some((entry) => occupiesPort(entry, params))
        : req.type === "dmz" &&
          state.dmz.some(
            (entry) => entry.conflict || (entry.wan === wan && entry.internalIp !== internalIp),
          );

    if (req.type.startsWith("dmz") && !conflict) await requireFreeSession(signal);

    const pending = await pendingEdit(signal);
    if (pending === "foreign") {
      throw opError("PENDING_CHANGES", "Há uma alteração de outra sessão ainda não gravada no equipamento.");
    }
    plan = {
      type: req.type,
      params,
      mappings,
      rule,
      exceptions,
      conflict,
      leftover: pending === "panel",
    };
    return state;
  }

  async function countSessions(signal) {
    const json = await session.read("display sec-session-mgmt/session-statistics", { signal });
    const raw = json?.["ipv4-session"];
    if (!/^\d{1,9}$/.test(String(raw ?? ""))) {
      throw opError("PRECONDITION_FAILED", "Contador de conexões fora do formato esperado.");
    }
    return Number(raw);
  }

  async function sampleSessions(signal) {
    const body = await runInHome(
      ["ipv4-session-verbose", "query-condition", `session-number ${SESSION_SAMPLE}`, "emit"],
      { signal, limitMs: SLOW_COMMAND_MS },
    );
    // Tabela vazia: o equipamento responde só com o prompt.
    if (!body) return [];
    let list = null;
    try {
      list =
        JSON.parse(body)["huawei-sec-session-mgmt:ipv4-session-verbose"]["ipv4-session-infos"][
          "ipv4-session-info"
        ];
    } catch {}
    if (!Array.isArray(list) || list.some((item) => !Number.isInteger(item?.["session-index"]))) {
      throw opError("PRECONDITION_FAILED", "Tabela de conexões fora do formato esperado.");
    }
    return list.map(sessionKey);
  }

  async function readState(req, { signal } = {}) {
    if (req?.type !== "conntrack_clear") return readNatState(req, signal);
    plan = null;
    conntrack = null;
    await requireFreeSession(signal);
    const counted = await countSessions(signal);
    const sample = await sampleSessions(signal);
    // Uma conexão pode nascer entre as duas leituras. Contada como 0, a limpeza não seria enviada
    // e a comparação a acharia "ainda presente".
    conntrack = { total: Math.max(counted, sample.length), sample, done: false };
    return { conntrackEntries: conntrack.total };
  }

  // A edição montada fica no equipamento mesmo que a sessão caia. Sem descartá-la, o próximo
  // `commit` de qualquer pessoa a aplicaria. Usa prazo próprio: a operação pode já ter
  // estourado o dela.
  async function abandonEdit() {
    const signal = AbortSignal.timeout(CLEANUP_MS);
    if (!session.closed) {
      try {
        await session.run(["discard", "return"], { signal });
        return;
      } catch {}
    }
    try {
      await reconnect(signal);
      if ((await pendingEdit(signal)) === "panel") {
        await session.run(["edit-config", "discard", "return"], { signal });
      }
    } catch {
      // Se nem isso der, a próxima operação reconhece a sobra do painel e a descarta.
    }
  }

  // Continua em sessão nova depois de perder a conexão. A nova também pode cair enquanto o
  // equipamento troca as regras, ou não achar vaga. `work` só lê ou grava o que já está ativo:
  // repetir não muda nada, e evita deixar a operação inconclusiva.
  async function inNewSession(signal, work) {
    for (let attempt = 1; ; attempt += 1) {
      try {
        await reconnect(signal);
        return await work?.();
      } catch (error) {
        const retryable =
          RETRYABLE_CODES.has(error?.code) || (error?.code === "TIMEOUT" && !signal?.aborted);
        if (!retryable || attempt === RECONNECT_ATTEMPTS) throw error;
        await sleep(RECONNECT_WAIT_MS, signal);
      }
    }
  }

  // Fim de uma mudança de DMZ, que derruba a conexão. `lostReply` é o erro de quando a resposta
  // do `commit` não chegou: aí só a leitura diz se valeu.
  const finishAfterDrop = ({ signal, appliedIn, lostReply }) =>
    afterSend(async () => {
      const applied = await inNewSession(signal, async () => {
        if (lostReply && !appliedIn(await readMappings(signal))) return false;
        await session.save({ signal, limitMs: SAVE_REPLY_MS });
        return true;
      });
      if (applied) return;
      await abandonEdit();
      throw lostReply;
    });

  // `appliedIn(mappings)` só existe para edições que derrubam a conexão.
  async function applyEdit(lines, { signal, appliedIn, conflictCode }) {
    if (!canonicalJsonEqual(await readMappings(signal), plan.mappings)) {
      throw opError("PRECONDITION_FAILED", "As regras NAT mudaram entre a leitura e o envio.");
    }
    try {
      await session.run(
        [
          "edit-config",
          ...(plan.leftover ? ["discard"] : []),
          "nat-server server-mappings",
          ...lines,
        ],
        { signal },
      );
    } catch (error) {
      await abandonEdit();
      const refused = !error?.code || error.code === "COMMAND_REJECTED";
      throw opError(refused ? "PRECONDITION_FAILED" : error.code, error.message);
    }

    // Daqui em diante, sem resposta do equipamento o resultado é desconhecido.
    try {
      await session.run(["commit"], {
        signal,
        limitMs: appliedIn ? LOST_REPLY_MS : SLOW_COMMAND_MS,
      });
    } catch (error) {
      if (error?.code !== "COMMAND_REJECTED") {
        if (appliedIn && !signal?.aborted) {
          return finishAfterDrop({ signal, appliedIn, lostReply: error });
        }
        await afterSend(() => {
          throw error;
        });
      }
      await abandonEdit();
      const untouched = await afterSend(async () =>
        canonicalJsonEqual(await readMappings(signal), plan.mappings),
      );
      throw opError(
        /conflict/i.test(error.detail) ? conflictCode : "PRECONDITION_FAILED",
        "O equipamento recusou a alteração.",
        untouched,
      );
    }
    if (appliedIn) return finishAfterDrop({ signal });
    await afterSend(async () => {
      await session.run(["return"], { signal });
      await session.save({ signal, limitMs: SLOW_COMMAND_MS });
    });
  }

  async function executeNat(req, signal) {
    const { type, parameters = {} } = req;
    const params = { ...parameters, wan: req.wan ?? parameters.wan };
    if (!plan || plan.type !== type || !canonicalJsonEqual(plan.params, params)) {
      throw opError("PRECONDITION_FAILED", "Estado NAT não lido para estes parâmetros.");
    }
    const { rule, exceptions, mappings, conflict } = plan;
    if (conflict) {
      throw opError(
        type === "dmz" ? "DMZ_CONFLICT" : "RULE_CONFLICT",
        "Conflito com regra existente no equipamento.",
      );
    }
    // Remover pelo nome apagaria também uma regra que alguém alterou fora do painel.
    if (type.endsWith("_remove") && !findExact(mappings, rule)) {
      throw opError("RULE_NOT_FOUND", "A regra do painel não está no equipamento como foi criada.");
    }
    const missing = (list) => list.filter((item) => !findExact(mappings, item));
    const removal = (name) => `remove server-mapping[name="${name}"]`;

    if (type === "port_forward") {
      await applyEdit(mappingCommands(rule), { signal, conflictCode: "RULE_CONFLICT" });
      return { applied: true, tag: rule.name };
    }
    if (type === "dmz") {
      const wanted = [...exceptions, rule];
      const toCreate = missing(wanted);
      if (toCreate.length === 0) {
        // Já ativa. Falta gravar quando o servidor caiu entre o `commit` e o `save`.
        const saved = mappingsOf(await readConfig("startup", signal));
        if (!wanted.every((item) => findExact(saved, item))) {
          await afterSend(() => session.save({ signal, limitMs: SLOW_COMMAND_MS }));
        }
      } else {
        await applyEdit(toCreate.flatMap(mappingCommands), {
          signal,
          appliedIn: (now) => toCreate.every((item) => findExact(now, item)),
          conflictCode: "DMZ_CONFLICT",
        });
      }
      return { applied: true, tag: rule.name, reused: toCreate.length === 0 };
    }
    const names = [rule.name];
    if (type === "dmz_remove") names.push(...panelExceptions(mappings, params.wan));
    await applyEdit(names.map(removal), {
      signal,
      appliedIn:
        type === "dmz_remove" ? (now) => !now.some((item) => names.includes(item.name)) : undefined,
      conflictCode: "PRECONDITION_FAILED",
    });
    return { applied: true, tag: rule.name, removedExceptionIds: names.slice(1) };
  }

  const panelExceptions = (mappings, wan) =>
    mappings
      .filter((item) => {
        const managed = classifyManaged(item);
        return managed?.kind === "exception" && managed.wan === wan;
      })
      .map((item) => item.name);

  // A limpeza apaga também a conexão deste terminal. Com DMZ ativa, ela passa por uma regra NAT
  // e às vezes a resposta não volta mais, embora a limpeza tenha sido feita. Segue em sessão
  // nova sem repetir o comando; quem decide é a comparação feita em `verifyConntrack`.
  async function clearSessions(signal) {
    try {
      await runInHome(["reset-ipv4-session", `session-number ${SESSIONS_PER_CALL}`, "emit"], {
        signal,
        limitMs: LOST_REPLY_MS,
      });
    } catch (error) {
      if (signal?.aborted || !["TIMEOUT", "CONNECTION_ERROR"].includes(error?.code)) throw error;
      await inNewSession(signal);
    }
  }

  async function executeConntrackClear(signal) {
    if (!conntrack) throw opError("PRECONDITION_FAILED", "Tabela de conexões não foi lida antes.");
    let present = conntrack.total;
    await afterSend(async () => {
      for (let call = 0; present > 0 && call < MAX_CLEAR_CALLS; call += 1) {
        await clearSessions(signal);
        // Uma chamada cobre até 1000: se havia menos que isso, tudo o que existia saiu. O
        // que aparecer depois é conexão nova.
        present = present <= SESSIONS_PER_CALL ? 0 : await countSessions(signal);
      }
    });
    conntrack.done = present === 0;
    return { clearedCount: conntrack.total };
  }

  async function execute(req, { signal } = {}) {
    if (req?.type === "conntrack_clear") return executeConntrackClear(signal);
    return executeNat(req, signal);
  }

  async function verifyConntrack(signal) {
    if (!conntrack?.done) return { verified: false };
    const before = new Set(conntrack.sample);
    const deadline = Date.now() + CONNTRACK_WAIT_MS;
    while (true) {
      const now = await sampleSessions(signal);
      if (!now.some((key) => before.has(key))) return { verified: true, clearedCount: conntrack.total };
      if (Date.now() >= deadline) return { verified: false };
      await sleep(CONNTRACK_POLL_MS, signal);
    }
  }

  // Confirma na configuração ativa e na de inicialização: regra só na ativa some no próximo
  // reinício. Serve também à reconciliação, sem `plan`: por isso relê a topologia.
  async function verifyState(req, signal) {
    const { type, parameters = {} } = req ?? {};
    if (session.closed) session = await openSession({ signal });
    if (type === "conntrack_clear") {
      return req.reconcile ? { verified: false } : verifyConntrack(signal);
    }
    const wan = req.wan ?? parameters.wan;
    const params = { ...parameters, wan };
    const states = [await readMappings(signal), mappingsOf(await readConfig("startup", signal))];

    if (type === "port_forward_remove" || type === "dmz_remove") {
      const name = type === "dmz_remove" ? dmzName(wan) : portForwardName(params);
      const gone = states.every(
        (mappings) =>
          !mappings.some((item) => item.name === name) &&
          (type !== "dmz_remove" || panelExceptions(mappings, wan).length === 0),
      );
      return { verified: gone };
    }
    let expected = [portForwardMapping(params)];
    if (type === "dmz") {
      const topology = await observeTopology({ session, signal });
      const routerIp = requireRouterIp(params.internalIp, topology);
      expected = [
        ...managementPorts.map((port) => exceptionMapping({ wan, port, routerIp })),
        dmzMapping(params),
      ];
    }
    return { verified: states.every((mappings) => expected.every((item) => findExact(mappings, item))) };
  }

  const verify = (req, { signal } = {}) => afterSend(() => verifyState(req, signal));

  async function listManagedRules({ wanTargets } = {}, { signal } = {}) {
    return listPanelRules(await readMappings(signal), Array.isArray(wanTargets) ? wanTargets : []);
  }

  return {
    readState,
    execute,
    verify,
    listManagedRules,
    close: () => session.close(),
  };
}
