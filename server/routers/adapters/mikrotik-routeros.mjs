import { createHash, timingSafeEqual } from "node:crypto";
import { HttpError } from "../../errors.mjs";
import {
  isForbiddenCidr,
  isForbiddenIp,
  parseCidr,
  parseIpLiteral,
} from "../network.mjs";
import {
  combineSignals,
  createMikrotikRestClient,
  MikrotikRestError,
} from "./mikrotik-rest-client.mjs";

// Perfil candidato: liberado só no IP de bancada (variáveis ROUTER_MIKROTIK_*_BENCH_HOST)
// enquanto é homologado.
export const MIKROTIK_CANDIDATE_MODEL = "RB750Gr3";
export const MIKROTIK_CANDIDATE_VERSION = "7.24.7";
export const MIKROTIK_CANDIDATE_CHANNEL = "long-term";

const CANDIDATE_ACTIONS = Object.freeze([
  "conntrack_clear",
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
]);

// Perfis aprovados em produção: publicam as ações em qualquer IP de gerência, sem
// variável de bancada. Entrar aqui exige o aceite completo pelo painel no equipamento
// real (docs/operacao-roteadores.md, 3.4). O casamento é exato: código do modelo
// cadastrado e lido do equipamento, versão e canal. Outro patch, outro canal ou só o
// nome comercial ("hEX") continuam sem ações.
export const MIKROTIK_APPROVED_PROFILES = Object.freeze([
  Object.freeze({
    model: "RB750Gr3",
    version: "7.24.7",
    channel: "long-term",
    // Aceite pelo painel na hEX em 08/12/2026.
    actions: CANDIDATE_ACTIONS,
  }),
]);

// Ações que dependem da topologia de NAT conferida no diagnóstico.
const NAT_ACTIONS = new Set(["port_forward", "dmz", "port_forward_remove", "dmz_remove"]);

// Desfazer só é publicado quando a criação correspondente também é: a publicação
// persistida da criação vale para a remoção (inclusive em linhas anteriores a ela).
const REMOVAL_COUNTERPART = Object.freeze({
  port_forward_remove: "port_forward",
  dmz_remove: "dmz",
});

const NAT_REMOVAL_ACTIONS = Object.freeze(Object.keys(REMOVAL_COUNTERPART));

const DEFAULT_CONNECT_TIMEOUT_MS = 5000;

export function buildHttpsTrustOptions(profile) {
  if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
    throw new Error("Perfil de confiança HTTPS inválido.");
  }
  if (profile.rejectUnauthorized === false) {
    throw new Error("Desabilitar validação de certificado HTTPS é proibido.");
  }
  const hasCa =
    typeof profile.caPem === "string" && profile.caPem.includes("BEGIN CERTIFICATE");
  const pins = Array.isArray(profile.sha256Pins) ? profile.sha256Pins : [];
  if (!hasCa && pins.length === 0) {
    throw new Error("Perfil de confiança HTTPS exige CA ou pin SHA-256 explícito.");
  }
  const normalizedPins = pins.map((pin) => {
    if (typeof pin !== "string") throw new Error("Pin SHA-256 HTTPS inválido.");
    const clean = pin.trim().replace(/=+$/, "");
    if (!/^SHA256:[A-Za-z0-9+/]{43}$/.test(clean)) {
      throw new Error("Pin SHA-256 HTTPS exige formato SHA256:<base64>.");
    }
    return clean;
  });

  const minVersion = profile.minVersion ?? "TLSv1.2";
  if (!["TLSv1.2", "TLSv1.3"].includes(minVersion)) {
    throw new Error("Versão mínima TLS inválida no perfil HTTPS.");
  }

  return {
    rejectUnauthorized: true,
    minVersion,
    ...(hasCa ? { ca: profile.caPem } : {}),
    ...(typeof profile.serverName === "string" && profile.serverName
      ? { servername: profile.serverName }
      : {}),
    ...(normalizedPins.length > 0
      ? {
          verifySpki(derCert) {
            const actual = `SHA256:${createHash("sha256").update(derCert).digest("base64").replace(/=+$/, "")}`;
            const left = Buffer.from(actual);
            return normalizedPins.some((p) => {
              const right = Buffer.from(p);
              return left.length === right.length && timingSafeEqual(left, right);
            });
          },
        }
      : {}),
  };
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function sanitizeShortToken(value, maxLen = 64) {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!clean || clean.length > maxLen) return null;
  return clean;
}

function canonicalIpOrNull(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  try {
    return parseIpLiteral(raw.trim()).canonical;
  } catch {
    return null;
  }
}

function isTruthyFlag(value) {
  return value === true || value === "true" || value === "yes";
}

export function parseMikrotikVersion(rawVersion) {
  const clean = sanitizeShortToken(rawVersion, 64);
  if (!clean) return null;
  const match = clean.match(
    /^(\d+)\.(\d+)(?:\.(\d+))?(?:(alpha\d*|beta\d*|rc\d*))?\s+\(([a-z0-9-]+)\)$/i,
  );
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = match[3] !== undefined ? Number(match[3]) : null;
  const prerelease = match[4] ? match[4].toLowerCase() : null;
  const channel = match[5].toLowerCase();
  if (!Number.isInteger(major) || !Number.isInteger(minor)) return null;
  if (patch !== null && !Number.isInteger(patch)) return null;
  const numericVersion = `${major}.${minor}${patch !== null ? `.${patch}` : ""}`;
  return {
    raw: `${numericVersion}${prerelease ?? ""} (${channel})`,
    version: numericVersion,
    major,
    minor,
    patch,
    prerelease,
    channel,
  };
}

function isSupportedDiagnosticLine(parsedVersion) {
  return Boolean(
    parsedVersion &&
      parsedVersion.major === 7 &&
      parsedVersion.minor === 24 &&
      !parsedVersion.prerelease,
  );
}

function matchesProfile(profile, { registeredModel, observedModel, parsedFirmware }) {
  return Boolean(
    profile &&
      registeredModel === profile.model &&
      observedModel === profile.model &&
      parsedFirmware &&
      !parsedFirmware.prerelease &&
      parsedFirmware.version === profile.version &&
      parsedFirmware.channel === profile.channel,
  );
}

const MIKROTIK_CANDIDATE_PROFILE = Object.freeze({
  model: MIKROTIK_CANDIDATE_MODEL,
  version: MIKROTIK_CANDIDATE_VERSION,
  channel: MIKROTIK_CANDIDATE_CHANNEL,
});

function isCompleteTopology(observedState) {
  if (!isPlainObject(observedState)) return false;
  if (observedState.topologyComplete === false) return false;
  if (
    !Array.isArray(observedState.lanNetworks) ||
    observedState.lanNetworks.length === 0 ||
    !Array.isArray(observedState.wanTargets) ||
    observedState.wanTargets.length === 0
  ) {
    return false;
  }
  for (const cidr of observedState.lanNetworks) {
    try {
      const parsed = parseCidr(cidr, { allowHostBits: false });
      if (parsed.family !== 4 || isForbiddenCidr(parsed)) return false;
    } catch {
      return false;
    }
  }
  for (const wan of observedState.wanTargets) {
    if (typeof wan !== "string" || !wan.trim() || /[\x00-\x1f\x7f]/.test(wan)) {
      return false;
    }
  }
  return true;
}

function parseTopology({ interfacesRaw, addressesRaw, managementHost }) {
  if (!Array.isArray(interfacesRaw) || !Array.isArray(addressesRaw)) {
    throw new MikrotikRestError(
      "error",
      "Formato inválido de interfaces ou endereços retornado pelo MikroTik.",
      "CONNECTION_ERROR",
    );
  }

  const canonicalMgmtIp = canonicalIpOrNull(managementHost);
  const activeInterfaces = new Set();

  for (const iface of interfacesRaw) {
    if (!isPlainObject(iface)) continue;
    const name = sanitizeShortToken(iface.name, 128);
    if (!name) continue;
    if (isTruthyFlag(iface.disabled)) continue;
    if (iface.running !== undefined && !isTruthyFlag(iface.running)) continue;
    const type = String(iface.type ?? "").trim().toLowerCase();
    if (type === "loopback" || name === "lo") continue;
    activeInterfaces.add(name);
  }

  const lanSet = new Set();
  const wanSet = new Set(activeInterfaces);

  for (const entry of addressesRaw) {
    if (!isPlainObject(entry)) continue;
    if (isTruthyFlag(entry.disabled) || isTruthyFlag(entry.invalid)) continue;
    const ifaceName = sanitizeShortToken(
      entry["actual-interface"] ?? entry.interface,
      128,
    );
    if (!ifaceName || !activeInterfaces.has(ifaceName)) continue;
    if (typeof entry.address !== "string") continue;
    const rawAddr = entry.address.trim();
    const slash = rawAddr.indexOf("/");
    if (slash <= 0) continue;

    let parsedCidr;
    let parsedIp;
    try {
      parsedCidr = parseCidr(rawAddr, { allowHostBits: true });
      parsedIp = parseIpLiteral(rawAddr.slice(0, slash));
    } catch {
      continue;
    }

    if (parsedCidr.family !== 4 || parsedIp.family !== 4) continue;
    if (isForbiddenCidr(parsedCidr) || isForbiddenIp(parsedIp)) continue;

    if (parsedCidr.prefix < 32) {
      lanSet.add(parsedCidr.canonical);
    }
    if (!canonicalMgmtIp || parsedIp.canonical !== canonicalMgmtIp) {
      wanSet.add(parsedIp.canonical);
    }
  }

  return {
    lanNetworks: [...lanSet].sort(),
    wanTargets: [...wanSet].sort(),
  };
}

async function probeRouter({ request, target, signal }) {
  const [resource, routerboard, identity] = await Promise.all([
    request("GET", "/system/resource", { signal }),
    request("GET", "/system/routerboard", { signal }),
    request("GET", "/system/identity", { signal }),
  ]);

  if (!isPlainObject(resource) || !isPlainObject(routerboard) || !isPlainObject(identity)) {
    throw new MikrotikRestError(
      "error",
      "Resposta de diagnóstico em formato inválido do roteador MikroTik.",
      "CONNECTION_ERROR",
    );
  }

  const parsedVersion = parseMikrotikVersion(resource.version);
  if (!parsedVersion) {
    throw new MikrotikRestError(
      "error",
      "Versão do RouterOS em formato inválido.",
      "CONNECTION_ERROR",
    );
  }

  const observedModel = sanitizeShortToken(routerboard.model);
  const observedIdentity = sanitizeShortToken(identity.name);
  const platformToken = sanitizeShortToken(resource.platform);
  const platformConfirmed = Boolean(
    platformToken && platformToken.toLowerCase() === "mikrotik",
  );

  if (!platformConfirmed) {
    return {
      status: "identity_mismatch",
      platformConfirmed: false,
      model: null,
      firmware: null,
      identity: null,
      observedState: null,
    };
  }

  const expectedModel = sanitizeShortToken(target?.model);
  if (!observedModel || (expectedModel && observedModel !== expectedModel)) {
    return {
      status: "identity_mismatch",
      platformConfirmed: true,
      model: observedModel,
      firmware: parsedVersion.raw,
      identity: observedIdentity,
      observedState: null,
    };
  }

  if (!isSupportedDiagnosticLine(parsedVersion)) {
    return {
      status: "unsupported_version",
      platformConfirmed: true,
      model: observedModel,
      firmware: parsedVersion.raw,
      identity: observedIdentity,
      observedState: null,
    };
  }

  const [interfacesRaw, addressesRaw] = await Promise.all([
    request("GET", "/interface", { signal }),
    request("GET", "/ip/address", { signal }),
  ]);

  const observedState = parseTopology({
    interfacesRaw,
    addressesRaw,
    managementHost: target?.host,
  });

  return {
    status: "valid",
    platformConfirmed: true,
    model: observedModel,
    firmware: parsedVersion.raw,
    identity: observedIdentity,
    observedState,
  };
}

function makePreSendError(status, message, code, extra = null) {
  const err = new HttpError(status, message);
  err.code = code;
  err.preSend = true;
  if (extra && typeof extra === "object") {
    Object.assign(err, extra);
  }
  return err;
}

function mapProbeFailureToPreSend(failure) {
  const code = String(failure?.code ?? "").toUpperCase();
  if (code === "TIMEOUT" || failure?.name === "AbortError") {
    return makePreSendError(
      504,
      "Tempo limite esgotado na comunicação com o roteador.",
      "TIMEOUT",
    );
  }
  if (code === "AUTH_FAILED") {
    return makePreSendError(
      401,
      "Falha de autenticação ao conectar no roteador.",
      "AUTH_FAILED",
    );
  }
  if (code === "IDENTITY_MISMATCH") {
    return makePreSendError(
      502,
      "Identidade TLS do roteador não confere.",
      "IDENTITY_MISMATCH",
    );
  }
  if (code === "NO_ROUTE") {
    return makePreSendError(
      502,
      "Sem rota de gerenciamento para o roteador.",
      "NO_ROUTE",
    );
  }
  return makePreSendError(
    502,
    "Falha ao abrir sessão HTTPS com o roteador MikroTik.",
    "CONNECTION_ERROR",
  );
}

async function resolveOperationsFactory(injectedFactory) {
  if (typeof injectedFactory === "function") return injectedFactory;
  try {
    const mod = await import("./mikrotik-routeros-operations.mjs");
    if (typeof mod?.createMikrotikOperations === "function") {
      return mod.createMikrotikOperations;
    }
  } catch {
    // Module B not available yet in isolated environment.
  }
  throw makePreSendError(
    501,
    "Módulo de operações MikroTik ainda não disponível neste ambiente.",
    "UNSUPPORTED_VERSION",
  );
}

export function createMikrotikRouterOsAdapter({
  benchHost = null,
  conntrackBenchHost = null,
  approvedProfiles = MIKROTIK_APPROVED_PROFILES,
  requestFactory = null,
  operationsFactory = null,
  connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
} = {}) {
  const canonicalBenchHost = canonicalIpOrNull(benchHost);
  const canonicalConntrackBenchHost = canonicalIpOrNull(conntrackBenchHost);
  const clientFactory =
    typeof requestFactory === "function"
      ? requestFactory
      : (opts) => createMikrotikRestClient(opts);

  function supportedActions(context) {
    if (!context || typeof context !== "object") {
      return [];
    }
    const mgmtHost = canonicalIpOrNull(context.managementHost);
    if (!mgmtHost) {
      return [];
    }
    const observed = {
      registeredModel: sanitizeShortToken(context.model),
      observedModel: sanitizeShortToken(context.observedModel),
      parsedFirmware: parseMikrotikVersion(context.firmware),
    };

    // Perfil aprovado vale em qualquer IP; o candidato, só no IP de bancada.
    let eligible = approvedProfiles.find((profile) => matchesProfile(profile, observed))
      ?.actions;
    if (
      !eligible &&
      (mgmtHost === canonicalBenchHost || mgmtHost === canonicalConntrackBenchHost) &&
      matchesProfile(MIKROTIK_CANDIDATE_PROFILE, observed)
    ) {
      eligible =
        mgmtHost === canonicalConntrackBenchHost ? ["conntrack_clear"] : CANDIDATE_ACTIONS;
    }
    if (!eligible) {
      return [];
    }
    const withoutNat = eligible.filter((action) => !NAT_ACTIONS.has(action));

    if (Object.hasOwn(context, "observedState")) {
      return isCompleteTopology(context.observedState) ? [...eligible] : withoutNat;
    }
    if (
      Object.hasOwn(context, "connectionStatus") &&
      context.connectionStatus !== "valid"
    ) {
      return [];
    }
    if (Array.isArray(context.availableActions)) {
      const persisted = new Set(context.availableActions);
      return eligible.filter((action) =>
        persisted.has(REMOVAL_COUNTERPART[action] ?? action),
      );
    }
    return withoutNat;
  }

  async function testConnection({
    target,
    credentials,
    trust,
    timeoutMs = connectTimeoutMs,
    signal,
  } = {}) {
    if (trust?.sshHostFingerprint && !trust?.httpsTrustProfile) {
      return {
        status: "unsupported_version",
        model: null,
        firmware: null,
        identity: null,
        observedState: null,
      };
    }

    const trustOptions = buildHttpsTrustOptions(trust?.httpsTrustProfile);

    if (!credentials?.username || !credentials?.password) {
      return {
        status: "auth_failed",
        model: null,
        firmware: null,
        identity: null,
        observedState: null,
      };
    }

    if (signal?.aborted) {
      return {
        status: "timeout",
        model: null,
        firmware: null,
        identity: null,
        observedState: null,
      };
    }

    try {
      const request = clientFactory({
        host: target?.host,
        port: target?.port,
        credentials,
        trust,
        trustOptions,
        timeoutMs,
        signal,
      });
      const probe = await probeRouter({ request, target, signal });
      return {
        status: probe.status,
        model: probe.model,
        firmware: probe.firmware,
        identity: probe.identity,
        observedState: probe.observedState,
      };
    } catch (failure) {
      return {
        status:
          typeof failure?.probeStatus === "string"
            ? failure.probeStatus
            : "error",
        model: null,
        firmware: null,
        identity: null,
        observedState: null,
      };
    }
  }

  async function open({
    target,
    expectedProfile = null,
    credentials,
    trust,
    timeoutMs = connectTimeoutMs,
    signal,
  } = {}) {
    if (signal?.aborted) {
      throw makePreSendError(
        504,
        "Operação cancelada antes de conectar.",
        "TIMEOUT",
      );
    }

    if (trust?.sshHostFingerprint && !trust?.httpsTrustProfile) {
      throw makePreSendError(
        501,
        "Transporte SSH para MikroTik não suportado.",
        "UNSUPPORTED_VERSION",
      );
    }

    let trustOptions;
    try {
      trustOptions = buildHttpsTrustOptions(trust?.httpsTrustProfile);
    } catch (err) {
      throw makePreSendError(
        422,
        err?.message ?? "Perfil de confiança HTTPS inválido.",
        "PRECONDITION_FAILED",
      );
    }

    if (!credentials?.username || !credentials?.password) {
      throw makePreSendError(
        401,
        "Credenciais do roteador ausentes.",
        "AUTH_FAILED",
      );
    }

    const expectedModel = sanitizeShortToken(expectedProfile?.model);
    const expectedFirmware = sanitizeShortToken(expectedProfile?.firmware);
    if (!expectedModel || !expectedFirmware) {
      throw makePreSendError(
        409,
        "Perfil esperado (modelo e firmware) do último diagnóstico é obrigatório.",
        "PRECONDITION_FAILED",
      );
    }

    const handleAbortController = new AbortController();
    const openSignal = combineSignals(signal, handleAbortController.signal);

    let rawRequest;
    let probe;
    try {
      rawRequest = clientFactory({
        host: target?.host,
        port: target?.port,
        credentials,
        trust,
        trustOptions,
        timeoutMs,
        signal: openSignal,
      });
      probe = await probeRouter({ request: rawRequest, target, signal: openSignal });
    } catch (failure) {
      throw mapProbeFailureToPreSend(failure);
    }

    const platformConfirmed = probe.platformConfirmed === true;
    const modelDrifted = Boolean(
      platformConfirmed &&
        expectedModel &&
        probe.model &&
        probe.model !== expectedModel,
    );
    const firmwareDrifted = Boolean(
      platformConfirmed &&
        probe.model &&
        expectedFirmware &&
        probe.firmware &&
        probe.firmware !== expectedFirmware,
    );

    if (modelDrifted || firmwareDrifted) {
      throw makePreSendError(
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
      if (probe.status === "unsupported_version") {
        throw makePreSendError(
          422,
          "Versão ou firmware do equipamento ainda sem suporte.",
          "UNSUPPORTED_VERSION",
        );
      }
      if (probe.status === "identity_mismatch") {
        throw makePreSendError(
          502,
          "Identidade do roteador não confere com o cadastro.",
          "IDENTITY_MISMATCH",
        );
      }
      throw makePreSendError(
        502,
        "Falha ao validar perfil do roteador MikroTik.",
        probe.status.toUpperCase(),
      );
    }

    let allowedActions = supportedActions({
      managementHost: target?.host,
      model: target?.model,
      observedModel: probe.model,
      firmware: probe.firmware,
      observedState: probe.observedState,
    });

    let closed = false;
    const assertOpen = () => {
      if (closed) {
        throw makePreSendError(
          409,
          "Conexão com o roteador já encerrada.",
          "PRECONDITION_FAILED",
        );
      }
    };

    const guardedRequest = async (method, path, options = {}) => {
      assertOpen();
      return rawRequest(method, path, options);
    };

    const observeTopology = async ({ signal: callSignal } = {}) => {
      assertOpen();
      const opSignal = combineSignals(openSignal, callSignal);
      const [interfacesRaw, addressesRaw] = await Promise.all([
        guardedRequest("GET", "/interface", { signal: opSignal }),
        guardedRequest("GET", "/ip/address", { signal: opSignal }),
      ]);
      return parseTopology({
        interfacesRaw,
        addressesRaw,
        managementHost: target?.host,
      });
    };

    const createOps = await resolveOperationsFactory(operationsFactory);
    // O IP e a porta de gerência permitem que a DMZ preserve o acesso do painel
    // (exceção da porta de gerência antes da regra de DMZ).
    const ops = await createOps({
      request: guardedRequest,
      observeTopology,
      signal: openSignal,
      timeoutMs,
      managementHost: target?.host ?? null,
      managementPort: target?.port ?? null,
    });

    if (
      !ops ||
      typeof ops.readState !== "function" ||
      typeof ops.execute !== "function" ||
      typeof ops.verify !== "function"
    ) {
      throw makePreSendError(
        501,
        "Implementação de operações MikroTik incompleta.",
        "UNSUPPORTED_VERSION",
      );
    }

    const close = async () => {
      if (closed) return;
      closed = true;
      handleAbortController.abort();
      if (typeof ops.close === "function") {
        try {
          await ops.close();
        } catch {}
      }
    };

    return {
      async readState(context, options) {
        assertOpen();
        if (context?.type !== undefined) {
          if (typeof context.type !== "string" || !allowedActions.includes(context.type)) {
            throw makePreSendError(
              409,
              "Ação não autorizada ou incompatível com o perfil qualificado.",
              "PRECONDITION_FAILED",
            );
          }
        }
        const state = await ops.readState(context, options);
        if (
          context?.type === "port_forward" ||
          context?.type === "dmz" ||
          context?.type === "port_forward_remove" ||
          context?.type === "dmz_remove"
        ) {
          const freshAllowed = supportedActions({
            managementHost: target?.host,
            model: target?.model,
            observedModel: probe.model,
            firmware: probe.firmware,
            observedState: state,
          });
          allowedActions = freshAllowed;
          if (!freshAllowed.includes(context.type)) {
            throw makePreSendError(
              409,
              "Capacidade de NAT do roteador foi perdida no diagnóstico atual.",
              "PRECONDITION_FAILED",
            );
          }
        }
        return state;
      },
      async execute(action, options) {
        assertOpen();
        if (
          !expectedModel ||
          !expectedFirmware ||
          !action ||
          typeof action !== "object" ||
          !allowedActions.includes(action.type)
        ) {
          throw makePreSendError(
            409,
            "Ação não autorizada ou incompatível com o perfil qualificado.",
            "PRECONDITION_FAILED",
          );
        }
        return ops.execute(action, options);
      },
      async verify(context, options) {
        assertOpen();
        return ops.verify(context, options);
      },
      // Leitura sem escrita das regras criadas pelo painel nas WAN cadastradas.
      async listManagedRules(context, options) {
        assertOpen();
        if (
          typeof ops.listManagedRules !== "function" ||
          !NAT_REMOVAL_ACTIONS.some((action) => allowedActions.includes(action))
        ) {
          throw makePreSendError(
            409,
            "Leitura de regras não autorizada ou incompatível com o perfil qualificado.",
            "PRECONDITION_FAILED",
          );
        }
        return ops.listManagedRules(context, options);
      },
      close,
    };
  }

  return {
    brand: "mikrotik",
    transport: "https",
    supportedActions,
    testConnection,
    open,
  };
}
