import { isIP } from "node:net";
import { badRequest } from "../errors.mjs";

export const OPERATION_TYPES = new Set([
  "conntrack_clear",
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
]);

// Operações que mudam o NAT do equipamento e, por isso, passam pelo mesmo
// contexto de LAN/WAN autorizadas e pela leitura de topologia.
export const NAT_OPERATION_TYPES = new Set([
  "port_forward",
  "dmz",
  "port_forward_remove",
  "dmz_remove",
]);

// Operações que desfazem uma regra criada pelo painel.
export const REMOVAL_OPERATION_TYPES = new Set([
  "port_forward_remove",
  "dmz_remove",
]);

const PORT_FORWARD_KEYS = new Set([
  "protocol",
  "externalPort",
  "internalIp",
  "internalPort",
  "wan",
]);

const DMZ_KEYS = new Set(["internalIp", "wan"]);
const TOP_LEVEL_KEYS = new Set(["type", "parameters", "idempotencyKey"]);

const ERROR_MESSAGES = Object.freeze({
  NO_ROUTE: {
    code: "no_route",
    message: "Sem rota de gerenciamento para o equipamento.",
  },
  IDENTITY_MISMATCH: {
    code: "identity_mismatch",
    message: "A identidade do equipamento não confere com o cadastro.",
  },
  AUTH_FAILED: {
    code: "auth_failed",
    message: "Falha de autenticação ao conectar no equipamento.",
  },
  UNSUPPORTED_VERSION: {
    code: "unsupported_version",
    message: "Versão ou firmware do equipamento ainda sem suporte.",
  },
  TIMEOUT: {
    code: "timeout",
    message: "Tempo limite esgotado ao comunicar com o equipamento.",
  },
  RULE_CONFLICT: {
    code: "rule_conflict",
    message: "Já existe uma regra conflitante para a porta e WAN informadas.",
  },
  DMZ_CONFLICT: {
    code: "dmz_conflict",
    message: "Já existe DMZ ativa conflitante na WAN selecionada.",
  },
  TOPOLOGY_MISMATCH: {
    code: "topology_mismatch",
    message:
      "As redes LAN ou alvos WAN cadastrados divergem do estado informado pelo equipamento.",
  },
  PRECONDITION_FAILED: {
    code: "precondition_failed",
    message: "Os requisitos do equipamento mudaram antes do envio.",
  },
  MANAGEMENT_PORT: {
    code: "management_port",
    message:
      "Esta porta é usada para gerenciar o próprio roteador e não pode ser redirecionada. Escolha outra porta externa.",
  },
  PENDING_CHANGES: {
    code: "pending_changes",
    message:
      "Há uma alteração de outra sessão ainda não gravada no equipamento. Grave ou descarte essa alteração nele e tente de novo; nada foi enviado.",
  },
  DEVICE_BUSY: {
    code: "device_busy",
    message:
      "O equipamento está com as sessões de acesso ocupadas (SSH e página web contam juntas). Saia das que não estiver usando ou aguarde uns 7 minutos e tente de novo.",
  },
  RULE_NOT_FOUND: {
    code: "rule_not_found",
    message:
      "A regra do painel não existe mais no equipamento ou foi alterada fora do painel. Atualize a lista de regras.",
  },
});

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(obj, allowed, errorMessage) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) throw badRequest(errorMessage);
  }
}

export function parseIpAddress(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const family = isIP(trimmed);
  if (family === 4) {
    const parts = trimmed.split(".");
    if (
      parts.length !== 4 ||
      parts.some((part) => !/^(?:0|[1-9][0-9]{0,2})$/.test(part))
    ) {
      return null;
    }
    const octets = parts.map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return null;
    let value = 0n;
    for (const octet of octets) {
      value = (value << 8n) | BigInt(octet);
    }
    return { family: 4, value, normalized: octets.join(".") };
  }
  if (family === 6) {
    let canonical;
    try {
      canonical = new URL(`http://[${trimmed}]`).hostname.slice(1, -1);
    } catch {
      return null;
    }
    const value = ipv6ToBigInt(canonical);
    if (value === null) return null;
    return { family: 6, value, normalized: canonical };
  }
  return null;
}

function ipv6ToBigInt(ip) {
  let addr = ip;
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) return null;
  const v4Idx = addr.lastIndexOf(":");
  if (addr.includes(".")) {
    const v4Part = addr.slice(v4Idx + 1);
    const v4 = parseIpAddress(v4Part);
    if (!v4 || v4.family !== 4) return null;
    const hi = ((v4.value >> 16n) & 0xffffn).toString(16);
    const lo = (v4.value & 0xffffn).toString(16);
    addr = `${addr.slice(0, v4Idx)}:${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) {
    return null;
  }
  const groups = [
    ...left,
    ...Array.from({ length: missing }, () => "0"),
    ...right,
  ];
  if (groups.length !== 8) return null;
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(parseInt(group, 16));
  }
  return value;
}

export function isForbiddenTargetIp(parsed) {
  if (!parsed) return true;
  if (parsed.family === 4) {
    const first = Number((parsed.value >> 24n) & 0xffn);
    const second = Number((parsed.value >> 16n) & 0xffn);
    if (first === 0) return true; // 0.0.0.0/8
    if (first === 127) return true; // 127.0.0.0/8 loopback
    if (first === 169 && second === 254) return true; // 169.254.0.0/16 link-local
    if (first >= 224) return true; // multicast (224/4) & reserved/broadcast (240/4)
    return false;
  }
  // IPv6 unspecified (::), loopback (::1), IPv4-mapped (::ffff:0:0/96),
  // link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8)
  if (parsed.value === 0n || parsed.value === 1n) return true;
  if ((parsed.value >> 32n) === 0xffffn) return true;
  const top10 = parsed.value >> 118n;
  if (top10 === 0x3fan || top10 === 0x3fbn) return true; // fe80::/10, fec0::/10
  const top8 = parsed.value >> 120n;
  if (top8 === 0xffn) return true; // ff00::/8
  return false;
}

function bigIntToIp(family, value) {
  if (family === 4) {
    return [24n, 16n, 8n, 0n].map((shift) => Number((value >> shift) & 0xffn)).join(".");
  }
  const groups = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((value >> shift) & 0xffffn).toString(16));
  }
  return new URL(`http://[${groups.join(":")}]`).hostname.slice(1, -1);
}

export function parseCidr(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const slash = trimmed.indexOf("/");
  if (slash === -1) return null;
  const ip = parseIpAddress(trimmed.slice(0, slash));
  const prefixStr = trimmed.slice(slash + 1);
  if (!ip || !/^(?:0|[1-9][0-9]{0,2})$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  const maxBits = ip.family === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 1 || prefix > maxBits) return null;
  const hostBits = BigInt(maxBits - prefix);
  const allOnes = (1n << BigInt(maxBits)) - 1n;
  const mask = hostBits === 0n ? allOnes : (allOnes << hostBits) & allOnes;
  const network = ip.value & mask;
  return {
    family: ip.family,
    prefix,
    network,
    mask,
    hostBits,
    normalized: `${bigIntToIp(ip.family, network)}/${prefix}`,
  };
}

export function ipInCidr(ipInput, cidrInput) {
  const ip = typeof ipInput === "string" ? parseIpAddress(ipInput) : ipInput;
  const cidr = typeof cidrInput === "string" ? parseCidr(cidrInput) : cidrInput;
  if (!ip || !cidr || ip.family !== cidr.family) return false;
  if ((ip.value & cidr.mask) !== cidr.network) return false;
  if (ip.family === 4 && cidr.prefix <= 30) {
    const hostMask = (1n << cidr.hostBits) - 1n;
    const host = ip.value & hostMask;
    if (host === 0n || host === hostMask) return false;
  }
  return true;
}

export function ipInAnyCidr(ipInput, cidrs) {
  if (!Array.isArray(cidrs) || cidrs.length === 0) return false;
  const ip = typeof ipInput === "string" ? parseIpAddress(ipInput) : ipInput;
  if (!ip) return false;
  return cidrs.some((cidr) => ipInCidr(ip, cidr));
}

function normalizePort(value, label) {
  let num;
  if (typeof value === "number") {
    num = value;
  } else if (typeof value === "string" && /^[1-9][0-9]{0,4}$/.test(value.trim())) {
    num = Number(value.trim());
  } else {
    throw badRequest(`${label} deve ser um inteiro entre 1 e 65535.`);
  }
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    throw badRequest(`${label} deve ser um inteiro entre 1 e 65535.`);
  }
  return num;
}

function normalizeTargetIp(value) {
  const parsed = parseIpAddress(value);
  if (!parsed || isForbiddenTargetIp(parsed)) {
    throw badRequest("Informe um IP interno válido para o equipamento.");
  }
  return parsed.normalized;
}

function normalizeWan(value) {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw badRequest("Alvo WAN inválido.");
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128 || /[\x00-\x1f]/.test(trimmed)) {
    throw badRequest("Alvo WAN inválido.");
  }
  return trimmed;
}

export function validateOperationPayload(body) {
  if (!isPlainObject(body)) {
    throw badRequest("Dados da operação inválidos.");
  }
  assertAllowedKeys(body, TOP_LEVEL_KEYS, "Campos não permitidos na operação.");

  const { type, parameters, idempotencyKey } = body;
  if (typeof type !== "string" || !OPERATION_TYPES.has(type)) {
    throw badRequest("Tipo de operação inválido.");
  }

  if (typeof idempotencyKey !== "string") {
    throw badRequest("Informe uma chave de idempotência válida.");
  }
  const cleanKey = idempotencyKey.trim();
  if (!cleanKey || cleanKey.length > 128 || /[\x00-\x1f]/.test(idempotencyKey)) {
    throw badRequest("Informe uma chave de idempotência válida.");
  }

  if (type === "conntrack_clear") {
    const rawParams = parameters === undefined ? {} : parameters;
    if (!isPlainObject(rawParams) || Object.keys(rawParams).length > 0) {
      throw badRequest("A limpeza de conntrack não aceita parâmetros adicionais.");
    }
    return { type, parameters: {}, idempotencyKey: cleanKey };
  }

  if (!isPlainObject(parameters)) {
    throw badRequest("Parâmetros da operação inválidos.");
  }

  if (type === "port_forward" || type === "port_forward_remove") {
    const removal = type === "port_forward_remove";
    assertAllowedKeys(
      parameters,
      PORT_FORWARD_KEYS,
      removal
        ? "Parâmetros não permitidos para remover redirecionamento de porta."
        : "Parâmetros não permitidos para redirecionamento de porta.",
    );
    const rawProto =
      typeof parameters.protocol === "string"
        ? parameters.protocol.trim().toLowerCase()
        : "";
    if (!["tcp", "udp"].includes(rawProto)) {
      throw badRequest("Protocolo deve ser tcp ou udp.");
    }
    const normalized = {
      protocol: rawProto,
      externalPort: normalizePort(parameters.externalPort, "Porta externa"),
      internalIp: normalizeTargetIp(parameters.internalIp),
      internalPort: normalizePort(parameters.internalPort, "Porta interna"),
    };
    const wan = normalizeWan(parameters.wan);
    if (wan !== undefined) normalized.wan = wan;
    else if (removal) throw badRequest("Informe a WAN do redirecionamento a remover.");
    return { type, parameters: normalized, idempotencyKey: cleanKey };
  }

  // type === "dmz" || type === "dmz_remove"
  const removal = type === "dmz_remove";
  assertAllowedKeys(
    parameters,
    DMZ_KEYS,
    removal
      ? "Parâmetros não permitidos para desativar a DMZ."
      : "Parâmetros não permitidos para configuração de DMZ.",
  );
  const normalized = {
    internalIp: normalizeTargetIp(parameters.internalIp),
  };
  const wan = normalizeWan(parameters.wan);
  if (wan !== undefined) normalized.wan = wan;
  else if (removal) throw badRequest("Informe a WAN da DMZ a desativar.");
  return { type, parameters: normalized, idempotencyKey: cleanKey };
}

export function validateResolutionInput(body) {
  if (!isPlainObject(body)) {
    throw badRequest("Informe a justificativa da resolução.");
  }
  assertAllowedKeys(body, new Set(["reason"]), "Campos não permitidos na resolução.");
  if (typeof body.reason !== "string") {
    throw badRequest("Informe uma justificativa válida.");
  }
  const reason = body.reason.replace(/\s+/g, " ").trim();
  if (reason.length < 3 || reason.length > 500 || /[\x00-\x1f]/.test(reason)) {
    throw badRequest("A justificativa deve ter entre 3 e 500 caracteres.");
  }
  return { reason };
}

export function validatePagination(query = {}) {
  const rawLimit = query?.limit;
  const rawOffset = query?.offset;

  let limit = 20;
  if (rawLimit !== undefined && rawLimit !== "") {
    const str = String(rawLimit).trim();
    if (!/^[0-9]+$/.test(str)) throw badRequest("Paginação inválida.");
    limit = Number(str);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      throw badRequest("Paginação inválida.");
    }
  }

  let offset = 0;
  if (rawOffset !== undefined && rawOffset !== "") {
    const str = String(rawOffset).trim();
    if (!/^[0-9]+$/.test(str)) throw badRequest("Paginação inválida.");
    offset = Number(str);
    if (!Number.isInteger(offset) || offset < 0 || offset > 1000000) {
      throw badRequest("Paginação inválida.");
    }
  }

  return { limit, offset };
}

export function canonicalJsonEqual(left, right) {
  const sortValue = (val) => {
    if (Array.isArray(val)) return val.map(sortValue);
    if (isPlainObject(val)) {
      const sorted = {};
      for (const key of Object.keys(val).sort()) {
        sorted[key] = sortValue(val[key]);
      }
      return sorted;
    }
    return val;
  };
  return JSON.stringify(sortValue(left)) === JSON.stringify(sortValue(right));
}

export function sanitizeRouterLanNetworks(raw) {
  if (!Array.isArray(raw)) return [];
  const result = [];
  for (const entry of raw) {
    const parsed = parseCidr(entry);
    if (parsed) result.push(parsed.normalized);
  }
  return result;
}

export function normalizeWanComparable(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128 || /[\x00-\x1f]/.test(trimmed)) {
    return null;
  }
  const ip = parseIpAddress(trimmed);
  if (ip) return ip.normalized;
  if (trimmed.includes("/")) {
    const cidr = parseCidr(trimmed);
    if (cidr) return cidr.normalized;
  }
  return trimmed;
}

export function sanitizeRouterWanTargets(raw) {
  if (!Array.isArray(raw)) return [];
  const result = [];
  for (const entry of raw) {
    const normalized = normalizeWanComparable(entry);
    if (normalized) result.push(normalized);
  }
  return result;
}

export function sanitizePreviousDmzState(dmzState, fallbackWan = null) {
  if (!isPlainObject(dmzState)) {
    return { enabled: false, internalIp: null, wan: fallbackWan ?? null };
  }
  const enabled = Boolean(dmzState.enabled);
  const parsedIp =
    typeof dmzState.internalIp === "string"
      ? parseIpAddress(dmzState.internalIp)?.normalized ?? null
      : null;
  let wan = fallbackWan ?? null;
  if (typeof dmzState.wan === "string") {
    const trimmed = dmzState.wan.trim();
    if (trimmed && trimmed.length <= 128 && !/[\x00-\x1f]/.test(trimmed)) {
      wan = trimmed;
    }
  }
  return {
    enabled,
    internalIp: enabled ? parsedIp : null,
    wan,
  };
}

function sanitizeSnapshotText(value, maxLen = 256) {
  if (typeof value !== "string") return null;
  const clean = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  return clean && clean.length <= maxLen ? clean : null;
}

function sanitizeSnapshotPort(value) {
  return Number.isInteger(value) && value >= 1 && value <= 65535 ? value : null;
}

// Retrato do que a remoção vai apagar, guardado em previous_state para auditoria.
// Só campos conhecidos e limitados chegam ao banco, nunca a resposta crua do roteador.
export function sanitizeRemovedRuleSnapshot(type, snapshot) {
  if (!isPlainObject(snapshot)) return null;
  const wan = sanitizeSnapshotText(snapshot.wan, 128);
  const internalIp = parseIpAddress(snapshot.internalIp)?.normalized ?? null;
  const comment = sanitizeSnapshotText(snapshot.comment);
  const ruleId = sanitizeSnapshotText(snapshot.ruleId, 64);
  if (!wan || !internalIp || !comment) return null;
  if (type === "port_forward_remove") {
    const protocol = ["tcp", "udp"].includes(snapshot.protocol) ? snapshot.protocol : null;
    const externalPort = sanitizeSnapshotPort(snapshot.externalPort);
    const internalPort = sanitizeSnapshotPort(snapshot.internalPort);
    if (!protocol || !externalPort || !internalPort) return null;
    return {
      kind: "port_forward",
      wan,
      protocol,
      externalPort,
      internalIp,
      internalPort,
      comment,
      ruleId,
    };
  }
  if (type === "dmz_remove") {
    const exceptions = Array.isArray(snapshot.managementExceptions)
      ? snapshot.managementExceptions.slice(0, 16).flatMap((entry) => {
          const port = sanitizeSnapshotPort(entry?.port);
          const exComment = sanitizeSnapshotText(entry?.comment);
          return port && exComment
            ? [{ port, comment: exComment, ruleId: sanitizeSnapshotText(entry?.ruleId, 64) }]
            : [];
        })
      : [];
    return {
      kind: "dmz",
      wan,
      internalIp,
      comment,
      ruleId,
      managementExceptions: exceptions,
    };
  }
  return null;
}

export function mapSanitizedError(error, fallbackCode = "connection_error") {
  if (fallbackCode === "post_send_timeout") {
    return {
      ok: false,
      code: "post_send_timeout",
      message:
        "Tempo limite esgotado após envio; resultado pendente de verificação.",
    };
  }
  const rawCode = String(error?.code ?? error?.statusCode ?? "").toUpperCase();
  if (rawCode && ERROR_MESSAGES[rawCode]) {
    return { ok: false, ...ERROR_MESSAGES[rawCode] };
  }
  if (error?.name === "AbortError" || rawCode === "ETIMEDOUT" || rawCode === "ABORT_ERR") {
    return { ok: false, ...ERROR_MESSAGES.TIMEOUT };
  }
  if (fallbackCode === "post_send_error") {
    return {
      ok: false,
      code: "post_send_error",
      message:
        "Falha ao confirmar a alteração após envio; verifique o equipamento.",
    };
  }
  return {
    ok: false,
    code: fallbackCode,
    message: "Não foi possível concluir a comunicação com o equipamento.",
  };
}

// Resultado de uma operação órfã (servidor caiu com a linha `running`) que ainda não tinha
// `dispatched_at`: o marco é gravado antes de qualquer escrita no equipamento, então nada foi
// enviado. É falha definitiva, não inconclusão, e não bloqueia o equipamento.
export function buildInterruptedBeforeSendResult() {
  return {
    ok: false,
    code: "interrupted_before_send",
    message: "O servidor parou antes de enviar a alteração; nada foi aplicado no equipamento.",
    reconciled: true,
  };
}

export function buildConfirmedResult({ type, parameters, wan, executeResult, previousDmz, reconciled = false }) {
  const messages = {
    conntrack_clear: "Tabela de conexões limpa; novas conexões podem surgir imediatamente.",
    port_forward: "Redirecionamento de porta aplicado e verificado.",
    dmz: "DMZ aplicada e verificada.",
    port_forward_remove: "Redirecionamento de porta removido e verificado.",
    dmz_remove: "DMZ desativada e verificada.",
  };
  const base = {
    ok: true,
    code: "confirmed",
    message: messages[type] ?? messages.dmz,
    ...(reconciled ? { reconciled: true } : {}),
  };
  if (type === "conntrack_clear") {
    if (
      Number.isInteger(executeResult?.clearedCount) &&
      executeResult.clearedCount >= 0
    ) {
      base.clearedCount = executeResult.clearedCount;
    }
    return base;
  }
  if (type === "port_forward" || type === "port_forward_remove") {
    const rule = {
      protocol: parameters.protocol,
      externalPort: parameters.externalPort,
      internalIp: parameters.internalIp,
      internalPort: parameters.internalPort,
      wan,
    };
    if (type === "port_forward_remove") base.removed = rule;
    else base.rule = rule;
    return base;
  }
  const dmz = {
    internalIp: parameters.internalIp,
    wan,
  };
  if (type === "dmz_remove") {
    base.removed = dmz;
    if (Array.isArray(executeResult?.removedExceptionIds)) {
      base.removedManagementExceptions = executeResult.removedExceptionIds.length;
    }
    return base;
  }
  base.dmz = dmz;
  if (previousDmz) {
    base.previousDmz = previousDmz;
  }
  return base;
}

function toIso(value) {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

export function serializeOperation(row) {
  return {
    id: row.id,
    companyId: row.company_id,
    routerId: row.router_id,
    userId: row.user_id,
    configVersion: row.config_version,
    type: row.type,
    parameters: row.parameters,
    status: row.status,
    createdAt: toIso(row.created_at),
    finishedAt: toIso(row.finished_at),
    result: row.result ?? null,
    resolution: row.resolved_at
      ? {
          resolvedAt: toIso(row.resolved_at),
          resolvedBy: row.resolved_by,
          reason: row.resolution_reason,
        }
      : null,
  };
}
