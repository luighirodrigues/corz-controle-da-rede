import { Client as SshClient } from "ssh2";
import { HttpError } from "../../errors.mjs";
import {
  isForbiddenCidr,
  isForbiddenIp,
  parseCidr,
  parseIpLiteral,
  validateSshFingerprint,
} from "../network.mjs";
import { createHuaweiOperations } from "./huawei-ar280-operations.mjs";
import { SshCommandError, openMdcliSession } from "./huawei-mdcli.mjs";

export { SshCommandError };

export const HUAWEI_AR280_SUPPORTED_MODEL = "AR280";
// Versão medida na bancada (28/12/2026). O diagnóstico aceita a mesma linha com outro
// SPC/B; as ações exigem a versão exata.
export const HUAWEI_AR280_SUPPORTED_FIRMWARE = "V600R026C00SPC100B529";
const DIAGNOSTIC_FIRMWARE_LINE = /^V600R026C00(?:SPC\d+)?(?:B\d+)?$/;

// Versões exatas com as ações aprovadas em qualquer IP. Só entram depois do aceite completo
// pelo painel no equipamento real: V600R026C00SPC100B529 foi aprovada em 29/12/2026.
export const HUAWEI_APPROVED_FIRMWARES = Object.freeze(["V600R026C00SPC100B529"]);
const PANEL_ACTIONS = Object.freeze([
  "conntrack_clear",
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
]);
const REMOVAL_COUNTERPART = Object.freeze({
  port_forward_remove: "port_forward",
  dmz_remove: "dmz",
});

const IDENTITY_CMD = "display devm/physical-entitys";
const INTERFACES_CMD = "display ifm/interfaces/";
const interfaceStateCmd = (name) => `display ifm/interfaces/interface[name="${name}"]/dynamic`;
// O nome vem do equipamento e volta em um comando: só passa o que é nome de interface.
const INTERFACE_NAME = /^[A-Za-z][A-Za-z0-9/.-]{0,62}$/;
// Cada candidata custa uma consulta (~0,2 s); acima disto a leitura fica incompleta.
const MAX_INTERFACE_QUERIES = 24;

function sanitizeShortToken(value, maxLen = 64) {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!clean || clean.length > maxLen) return null;
  return clean;
}

const isPlainObject = (value) => Boolean(value) && typeof value === "object" && !Array.isArray(value);

// A placa principal ("mpuModule") traz o modelo em `name` e a versão em `software-version`.
export function parseHuaweiIdentity(json) {
  const entities = isPlainObject(json) ? json["physical-entity"] : null;
  const board = Array.isArray(entities)
    ? entities.find((item) => isPlainObject(item) && item.class === "mpuModule")
    : null;
  return {
    model: sanitizeShortToken(board?.name),
    firmware: sanitizeShortToken(board?.["software-version"]),
  };
}

function parseIpv4Addresses(iface) {
  const list = iface["huawei-ip:ipv4"]?.addresses?.address;
  const out = [];
  for (const entry of Array.isArray(list) ? list : []) {
    try {
      const ip = parseIpLiteral(entry?.ip);
      const maskBits = parseIpLiteral(entry?.mask).value.toString(2).padStart(32, "0");
      if (ip.family !== 4 || !/^1*0*$/.test(maskBits)) continue;
      const prefix = maskBits.replace(/0/g, "").length;
      const network = parseCidr(`${ip.canonical}/${prefix}`, { allowHostBits: true });
      if (isForbiddenIp(ip) || isForbiddenCidr(network)) continue;
      out.push({ ip: ip.canonical, network });
    } catch {
      // Endereço ilegível não vira rede autorizada.
    }
  }
  return out;
}

// WAN: interface com NAT de saída ligado. LAN: Vlanif com IPv4 e sem NAT. Uma Vlanif com
// NAT ou uma porta roteada sem NAT são ambíguas e ficam fora das duas listas.
export function parseHuaweiInterfaces(json) {
  const list = isPlainObject(json) ? json.interface : null;
  if (!Array.isArray(list)) {
    throw new SshCommandError(
      "error",
      "Lista de interfaces fora do formato esperado.",
      "CONNECTION_ERROR",
    );
  }
  const candidates = [];
  for (const iface of list) {
    if (!isPlainObject(iface) || typeof iface.name !== "string") continue;
    if (!INTERFACE_NAME.test(iface.name) || iface["admin-status"] === "down") continue;
    const isVlanif = iface.type === "Vlanif";
    const hasNat = iface["huawei-nat:nat"]?.["nat-enable"] === true;
    if (isVlanif === hasNat) continue;
    const addresses = parseIpv4Addresses(iface);
    if (isVlanif && addresses.length === 0) continue;
    candidates.push({ name: iface.name, role: isVlanif ? "lan" : "wan", addresses });
  }
  return candidates;
}

async function readIdentity(session, options) {
  return {
    ...parseHuaweiIdentity(await session.read(IDENTITY_CMD, options)),
    identity: sanitizeShortToken(session.systemName),
  };
}

// `lanAddresses` guarda o IP do próprio roteador em cada LAN, usado nas exceções da DMZ.
// A WAN é sempre o nome da interface: é nela que as regras são gravadas, e o IP pode mudar.
async function observeTopology({ session, signal }) {
  const candidates = parseHuaweiInterfaces(await session.read(INTERFACES_CMD, { signal }));
  const lanAddresses = [];
  const wanTargets = [];
  for (const { name, role, addresses } of candidates.slice(0, MAX_INTERFACE_QUERIES)) {
    const state = await session.read(interfaceStateCmd(name), { signal });
    if (state?.["ipv4-status"] !== "up") continue;
    if (role === "wan") wanTargets.push(name);
    else lanAddresses.push(...addresses.filter(({ network }) => network.prefix < 32));
  }
  return {
    lanNetworks: [...new Set(lanAddresses.map(({ network }) => network.canonical))].sort(),
    wanTargets: wanTargets.sort(),
    lanAddresses,
    ...(candidates.length > MAX_INTERFACE_QUERIES ? { incomplete: true } : {}),
  };
}

async function readTopology(session, options = {}) {
  const { lanAddresses: _internal, ...observed } = await observeTopology({ session, ...options });
  return observed;
}

const isCompleteTopology = (state) =>
  isPlainObject(state) &&
  state.incomplete !== true &&
  [state.lanNetworks, state.wanTargets].every((list) => Array.isArray(list) && list.length > 0);

function preSendError(status, message, code, extra = {}) {
  return Object.assign(new HttpError(status, message), { code, preSend: true, ...extra });
}

export function createHuaweiAr280Adapter({
  sshClientFactory = () => new SshClient(),
  connectTimeoutMs = 5000,
  benchHost = null,
  approvedFirmwares = HUAWEI_APPROVED_FIRMWARES,
} = {}) {
  const failedProbe = (status) => ({
    status,
    model: null,
    firmware: null,
    identity: null,
    observedState: null,
  });

  // Modelo e versão exatos. O IP de bancada só faz diferença para versão ainda não aprovada.
  function supportedActions(context = {}) {
    const { managementHost, model, observedModel, firmware } = context ?? {};
    if (model !== HUAWEI_AR280_SUPPORTED_MODEL || observedModel !== HUAWEI_AR280_SUPPORTED_MODEL) {
      return [];
    }
    const onBench =
      Boolean(benchHost) &&
      managementHost === benchHost &&
      firmware === HUAWEI_AR280_SUPPORTED_FIRMWARE;
    if (!onBench && !approvedFirmwares.includes(firmware)) return [];
    if (Object.hasOwn(context, "observedState")) {
      return isCompleteTopology(context.observedState) ? [...PANEL_ACTIONS] : ["conntrack_clear"];
    }
    // Sem leitura nova valem só as ações gravadas no último teste de conexão.
    if (!Array.isArray(context.availableActions)) return ["conntrack_clear"];
    return PANEL_ACTIONS.filter((action) =>
      context.availableActions.includes(REMOVAL_COUNTERPART[action] ?? action),
    );
  }

  const sessionOptions = ({ target, credentials, trust, timeoutMs = connectTimeoutMs }) => ({
    sshClientFactory,
    host: target.host,
    port: target.port,
    username: credentials.username,
    password: credentials.password,
    expectedFingerprint: validateSshFingerprint(trust?.sshHostFingerprint),
    timeoutMs,
  });

  async function connectAndProbe({ writable = false, ...params }) {
    const { credentials, trust, signal } = params;
    validateSshFingerprint(trust?.sshHostFingerprint);
    if (!credentials?.username || !credentials?.password) {
      return { session: null, probe: failedProbe("auth_failed") };
    }
    let session = null;
    try {
      session = await openMdcliSession({ ...sessionOptions(params), signal, writable });
      const observed = await readIdentity(session);
      let status = "valid";
      if (!observed.model && !observed.firmware) status = "error";
      else if (observed.model !== HUAWEI_AR280_SUPPORTED_MODEL) status = "identity_mismatch";
      else if (!DIAGNOSTIC_FIRMWARE_LINE.test(observed.firmware ?? "")) status = "unsupported_version";
      const observedState = status === "valid" ? await readTopology(session) : null;
      return { session, probe: { status, ...observed, observedState } };
    } catch (failure) {
      session?.close();
      return {
        session: null,
        probe: failedProbe(failure?.probeStatus ?? "error"),
        busy: failure?.code === "DEVICE_BUSY",
      };
    }
  }

  return {
    brand: "huawei",
    model: HUAWEI_AR280_SUPPORTED_MODEL,
    transport: "ssh",
    supportedActions,
    async testConnection(params) {
      const { session, probe } = await connectAndProbe(params);
      session?.close();
      return probe;
    },
    async open(params) {
      const expected = params.expectedProfile;
      if (!expected?.model || !expected?.firmware) {
        throw preSendError(
          409,
          "Perfil esperado (modelo e firmware) do último diagnóstico é obrigatório.",
          "PRECONDITION_FAILED",
        );
      }
      const { session, probe, busy } = await connectAndProbe({ ...params, writable: true });
      const drifted =
        probe.model &&
        probe.firmware &&
        (probe.model !== expected.model || probe.firmware !== expected.firmware);
      if (drifted) {
        session?.close();
        throw preSendError(
          409,
          "Perfil observado do roteador divergiu do último diagnóstico.",
          "ROUTER_PROFILE_CHANGED",
          {
            observedProfile: {
              model: probe.model,
              firmware: probe.firmware,
              identity: probe.identity,
            },
          },
        );
      }
      if (probe.status !== "valid") {
        session?.close();
        throw preSendError(
          probe.status === "timeout" ? 504 : probe.status === "unsupported_version" ? 422 : 502,
          `Falha ao abrir conexão segura com o roteador (${probe.status}).`,
          busy ? "DEVICE_BUSY" : probe.status.toUpperCase(),
        );
      }
      const allowed = supportedActions({
        managementHost: params.target.host,
        model: params.target.model,
        observedModel: probe.model,
        firmware: probe.firmware,
        observedState: probe.observedState,
      });
      const ops = createHuaweiOperations({
        session,
        openSession: ({ signal }) =>
          openMdcliSession({ ...sessionOptions(params), signal, writable: true }),
        observeTopology,
        managementPort: params.target.port,
      });
      let closed = false;
      const requireAllowed = (type) => {
        if (closed) {
          throw preSendError(409, "Conexão com o roteador já encerrada.", "PRECONDITION_FAILED");
        }
        if (!allowed.includes(type)) {
          throw preSendError(
            501,
            "Ação não homologada para este Huawei AR280.",
            "UNSUPPORTED_VERSION",
          );
        }
      };
      return {
        async readState(context, options) {
          if (context?.type !== undefined) {
            requireAllowed(context.type);
            return ops.readState(context, options);
          }
          const observed = await readIdentity(session, { signal: options?.signal });
          if (!observed.model || !observed.firmware) {
            throw new SshCommandError(
              "error",
              "O equipamento não informou modelo e versão.",
              "CONNECTION_ERROR",
            );
          }
          return { ...observed, ...(await readTopology(session, { signal: options?.signal })) };
        },
        async execute(action, options) {
          requireAllowed(action?.type);
          return ops.execute(action, options);
        },
        async verify(context, options) {
          if (closed || !allowed.includes(context?.type)) return { verified: false };
          return ops.verify(context, options);
        },
        async listManagedRules(context, options) {
          requireAllowed("port_forward_remove");
          return ops.listManagedRules(context, options);
        },
        async close() {
          closed = true;
          ops.close();
        },
      };
    },
  };
}
