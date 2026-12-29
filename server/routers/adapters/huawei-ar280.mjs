import { Client as SshClient } from "ssh2";
import { HttpError } from "../../errors.mjs";
import {
  isForbiddenCidr,
  isForbiddenIp,
  parseCidr,
  parseIpLiteral,
  validateSshFingerprint,
} from "../network.mjs";
import { SshCommandError, openMdcliSession } from "./huawei-mdcli.mjs";

export { SshCommandError };

export const HUAWEI_AR280_SUPPORTED_MODEL = "AR280";
// Versão medida na bancada (28/12/2026). O diagnóstico aceita a mesma linha com outro
// SPC/B; ações de escrita, quando existirem, devem exigir a versão homologada exata.
export const HUAWEI_AR280_SUPPORTED_FIRMWARE = "V600R026C00SPC100B529";
const DIAGNOSTIC_FIRMWARE_LINE = /^V600R026C00(?:SPC\d+)?(?:B\d+)?$/;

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

async function readTopology(session, managementHost, options) {
  const candidates = parseHuaweiInterfaces(await session.read(INTERFACES_CMD, options));
  const lan = new Set();
  const wan = new Set();
  for (const { name, role, addresses } of candidates.slice(0, MAX_INTERFACE_QUERIES)) {
    const state = await session.read(interfaceStateCmd(name), options);
    if (state?.["ipv4-status"] !== "up") continue;
    if (role === "lan") {
      for (const { network } of addresses) if (network.prefix < 32) lan.add(network.canonical);
      continue;
    }
    wan.add(name);
    for (const { ip } of addresses) if (ip !== managementHost) wan.add(ip);
  }
  return {
    lanNetworks: [...lan].sort(),
    wanTargets: [...wan].sort(),
    ...(candidates.length > MAX_INTERFACE_QUERIES ? { incomplete: true } : {}),
  };
}

function preSendError(status, message, code, extra = {}) {
  return Object.assign(new HttpError(status, message), { code, preSend: true, ...extra });
}

export function createHuaweiAr280Adapter({
  sshClientFactory = () => new SshClient(),
  connectTimeoutMs = 5000,
} = {}) {
  const failedProbe = (status) => ({
    status,
    model: null,
    firmware: null,
    identity: null,
    observedState: null,
  });

  async function connectAndProbe({ target, credentials, trust, timeoutMs = connectTimeoutMs, signal }) {
    const expectedFingerprint = validateSshFingerprint(trust?.sshHostFingerprint);
    if (!credentials?.username || !credentials?.password) {
      return { session: null, probe: failedProbe("auth_failed") };
    }
    let session = null;
    try {
      session = await openMdcliSession({
        sshClientFactory,
        host: target.host,
        port: target.port,
        username: credentials.username,
        password: credentials.password,
        expectedFingerprint,
        timeoutMs,
        signal,
      });
      const observed = await readIdentity(session);
      let status = "valid";
      if (!observed.model && !observed.firmware) status = "error";
      else if (observed.model !== HUAWEI_AR280_SUPPORTED_MODEL) status = "identity_mismatch";
      else if (!DIAGNOSTIC_FIRMWARE_LINE.test(observed.firmware ?? "")) status = "unsupported_version";
      const observedState = status === "valid" ? await readTopology(session, target.host) : null;
      return { session, probe: { status, ...observed, observedState } };
    } catch (failure) {
      session?.close();
      return { session: null, probe: failedProbe(failure?.probeStatus ?? "error") };
    }
  }

  return {
    brand: "huawei",
    model: HUAWEI_AR280_SUPPORTED_MODEL,
    transport: "ssh",
    supportedActions() {
      // Somente diagnóstico: nenhuma ação é publicada antes da homologação de escrita.
      return [];
    },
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
      const { session, probe } = await connectAndProbe(params);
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
          probe.status.toUpperCase(),
        );
      }
      return {
        async readState(_context, options) {
          const observed = await readIdentity(session, { signal: options?.signal });
          if (!observed.model || !observed.firmware) {
            throw new SshCommandError(
              "error",
              "O equipamento não informou modelo e versão.",
              "CONNECTION_ERROR",
            );
          }
          return {
            ...observed,
            ...(await readTopology(session, params.target.host, { signal: options?.signal })),
          };
        },
        async execute() {
          throw preSendError(
            501,
            "Escrita em produção no Huawei AR280 não habilitada sem homologação de bancada.",
            "UNSUPPORTED_VERSION",
          );
        },
        async verify() {
          return { verified: false, readOnly: true };
        },
        async close() {
          session.close();
        },
      };
    },
  };
}
