import { isIP } from "node:net";
import { badRequest } from "../errors.mjs";

const MASK_32 = 0xffffffffn;
const MASK_128 = (1n << 128n) - 1n;

function ipv4ToBigInt(ip) {
  const parts = ip.split(".").map(Number);
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function bigIntToIpv4(value) {
  return [
    Number((value >> 24n) & 0xffn),
    Number((value >> 16n) & 0xffn),
    Number((value >> 8n) & 0xffn),
    Number(value & 0xffn),
  ].join(".");
}

function expandIpv6Groups(ip) {
  let working = ip.toLowerCase();
  const lastColon = working.lastIndexOf(":");
  if (working.includes(".")) {
    const ipv4Part = working.slice(lastColon + 1);
    const v4 = ipv4ToBigInt(ipv4Part);
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = working.split("::");
  if (halves.length === 1) {
    return halves[0].split(":").map((g) => parseInt(g, 16));
  }
  const left = halves[0] ? halves[0].split(":").map((g) => parseInt(g, 16)) : [];
  const right = halves[1] ? halves[1].split(":").map((g) => parseInt(g, 16)) : [];
  const zeros = new Array(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

function ipv6ToBigInt(ip) {
  const groups = expandIpv6Groups(ip);
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(group);
  return value;
}

function bigIntToIpv6(value) {
  const groups = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  // RFC 5952 longest run of >= 2 zero groups
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === "0") {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.join(":");
  const left = groups.slice(0, bestStart).join(":");
  const right = groups.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

export function parseIpLiteral(raw, label = "IP de gerenciamento") {
  if (typeof raw !== "string" || !raw || raw.trim() !== raw)
    throw badRequest(`${label} exige um endereço IP literal válido.`);
  const family = isIP(raw);
  if (family !== 4 && family !== 6)
    throw badRequest(`${label} exige um endereço IP literal válido.`);
  if (family === 4) {
    const value = ipv4ToBigInt(raw);
    return { family: 4, value, canonical: bigIntToIpv4(value) };
  }
  const value = ipv6ToBigInt(raw);
  return { family: 6, value, canonical: bigIntToIpv6(value) };
}

export function parseCidr(raw, { allowHostBits = false, allowDefaultRoute = false, label = "CIDR" } = {}) {
  if (typeof raw !== "string" || !raw || raw.trim() !== raw)
    throw badRequest(`${label} inválido.`);
  const slash = raw.indexOf("/");
  if (slash <= 0 || raw.indexOf("/", slash + 1) !== -1)
    throw badRequest(`${label} inválido.`);
  const ipPart = raw.slice(0, slash);
  const prefixPart = raw.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixPart)) throw badRequest(`${label} inválido.`);
  const ip = parseIpLiteral(ipPart, label);
  const maxPrefix = ip.family === 4 ? 32 : 128;
  const prefix = Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix)
    throw badRequest(`${label} inválido.`);
  if (!allowDefaultRoute && prefix === 0)
    throw badRequest(`${label} não pode ser rota padrão (/0).`);
  const fullMask = ip.family === 4 ? MASK_32 : MASK_128;
  const shift = BigInt(maxPrefix - prefix);
  const mask = prefix === 0 ? 0n : (fullMask << shift) & fullMask;
  const network = ip.value & mask;
  if (!allowHostBits && network !== ip.value)
    throw badRequest(`${label} possui bits de host definidos.`);
  const broadcast = network | (~mask & fullMask);
  const canonicalIp = ip.family === 4 ? bigIntToIpv4(network) : bigIntToIpv6(network);
  return {
    family: ip.family,
    prefix,
    mask,
    network,
    broadcast,
    canonical: `${canonicalIp}/${prefix}`,
  };
}

const FORBIDDEN_V4_RANGES = [
  "0.0.0.0/8",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
].map((c) => parseCidr(c, { allowDefaultRoute: true }));

const FORBIDDEN_V6_RANGES = [
  "::/128",
  "::1/128",
  "::ffff:0:0/96",
  "fe80::/10",
  "fec0::/10",
  "ff00::/8",
].map((c) => parseCidr(c, { allowDefaultRoute: true }));

export function isForbiddenIp(parsedIp) {
  const ranges = parsedIp.family === 4 ? FORBIDDEN_V4_RANGES : FORBIDDEN_V6_RANGES;
  return ranges.some((r) => (parsedIp.value & r.mask) === r.network);
}

export function isForbiddenCidr(parsedCidr) {
  const ranges = parsedCidr.family === 4 ? FORBIDDEN_V4_RANGES : FORBIDDEN_V6_RANGES;
  return ranges.some(
    (r) => parsedCidr.network <= r.broadcast && parsedCidr.broadcast >= r.network,
  );
}

export function ipInCidr(parsedIp, parsedCidr) {
  return (
    parsedIp.family === parsedCidr.family &&
    (parsedIp.value & parsedCidr.mask) === parsedCidr.network
  );
}

export function companyRouteEntry(companyId, config) {
  if (!config?.routerCompanyRoutes || companyId == null) return null;
  const entry = config.routerCompanyRoutes[String(companyId)];
  if (!entry || typeof entry.routeId !== "string" || !entry.routeId.trim()) return null;
  return entry;
}

export function hasRouteSeparation(companyA, companyB, config) {
  if (companyA === companyB) return true;
  const a = companyRouteEntry(companyA, config);
  const b = companyRouteEntry(companyB, config);
  return Boolean(a && b && a.routeId !== b.routeId);
}

export function validateManagementHost(rawHost, { config, companyId } = {}) {
  const ip = parseIpLiteral(rawHost, "Host de gerenciamento");
  if (isForbiddenIp(ip))
    throw badRequest("Faixa de IP especial é proibida para gerenciamento.");
  const rawCidrs = config?.routerManagementCidrs ?? [];
  if (!Array.isArray(rawCidrs) || rawCidrs.length === 0)
    throw badRequest("Nenhuma rede de gerenciamento permitida configurada no servidor.");
  const allowlist = rawCidrs.map((c) => parseCidr(c, { label: "Rede de gerenciamento" }));
  if (!allowlist.some((cidr) => ipInCidr(ip, cidr)))
    throw badRequest("IP de gerenciamento fora das redes permitidas no servidor.");
  const route = companyRouteEntry(companyId, config);
  if (Array.isArray(route?.cidrs) && route.cidrs.length > 0) {
    const routeCidrs = route.cidrs.map((c) => parseCidr(c, { label: "Rota da empresa" }));
    if (!routeCidrs.some((cidr) => ipInCidr(ip, cidr)))
      throw badRequest("IP de gerenciamento fora da rota configurada para a empresa.");
  }
  return ip.canonical;
}

export function validateManagementPort(rawPort) {
  if (typeof rawPort !== "number" || !Number.isInteger(rawPort) || rawPort < 1 || rawPort > 65535)
    throw badRequest("Porta de gerenciamento inválida (1 a 65535).");
  return rawPort;
}

export function validateLanNetworks(raw) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 32)
    throw badRequest("lanNetworks deve ser um array com até 32 redes CIDR.");
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    const cidr = parseCidr(item, { label: "Rede LAN" });
    if (isForbiddenCidr(cidr))
      throw badRequest("Rede LAN não pode incluir faixas especiais proibidas.");
    if (seen.has(cidr.canonical))
      throw badRequest("Redes LAN não devem se repetir.");
    seen.add(cidr.canonical);
    out.push(cidr.canonical);
  }
  return out;
}

export function validateWanTargets(raw, { managementHost } = {}) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 32)
    throw badRequest("wanTargets deve ser um array com até 32 destinos.");
  const mgmtIp = managementHost ? parseIpLiteral(managementHost) : null;
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    if (typeof item !== "string")
      throw badRequest("Destino WAN inválido.");
    const trimmed = item.trim();
    if (
      !trimmed ||
      trimmed !== item ||
      trimmed.length > 128 ||
      /[\x00-\x20\x7f]/.test(trimmed)
    )
      throw badRequest("Destino WAN inválido.");
    let normalized = trimmed;
    const slash = trimmed.indexOf("/");
    if (isIP(trimmed)) {
      const wanIp = parseIpLiteral(trimmed, "Destino WAN");
      if (isForbiddenIp(wanIp))
        throw badRequest("Destino WAN não pode usar faixa de IP especial.");
      if (mgmtIp && wanIp.canonical === mgmtIp.canonical)
        throw badRequest("IP de gerenciamento deve ser separado dos destinos WAN.");
      normalized = wanIp.canonical;
    } else if (slash > 0 && isIP(trimmed.slice(0, slash))) {
      const wanCidr = parseCidr(trimmed, { allowHostBits: true, label: "Destino WAN" });
      if (isForbiddenCidr(wanCidr))
        throw badRequest("Destino WAN não pode usar faixa de IP especial.");
      if (mgmtIp && ipInCidr(mgmtIp, wanCidr))
        throw badRequest("IP de gerenciamento deve ser separado dos destinos WAN.");
      normalized = wanCidr.canonical;
    }
    if (seen.has(normalized))
      throw badRequest("Destinos WAN não devem se repetir.");
    seen.add(normalized);
    out.push(normalized);
  }
  return out;
}

export function validateSshFingerprint(raw) {
  if (typeof raw !== "string")
    throw badRequest("sshHostFingerprint exige formato SHA256 padrão OpenSSH.");
  const normalized = raw.trim().replace(/=+$/, "");
  if (!/^SHA256:[A-Za-z0-9+/]{43}$/.test(normalized))
    throw badRequest("sshHostFingerprint exige formato SHA256:<base64> padrão OpenSSH.");
  return normalized;
}

export function validateHttpsTrustProfile(raw, config) {
  if (typeof raw !== "string" || !/^[a-zA-Z0-9._-]{1,64}$/.test(raw))
    throw badRequest("Perfil de confiança HTTPS inválido.");
  const profiles = config?.routerHttpsTrustProfiles;
  if (!profiles || !Object.hasOwn(profiles, raw) || !profiles[raw])
    throw badRequest("Perfil de confiança HTTPS não configurado no ambiente.");
  return raw;
}

function normalizeObservedWanToken(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (isIP(trimmed)) return parseIpLiteral(trimmed, "Destino WAN").canonical;
  const slash = trimmed.indexOf("/");
  if (slash > 0 && isIP(trimmed.slice(0, slash))) {
    try {
      return parseCidr(trimmed, { allowHostBits: true, label: "Destino WAN" }).canonical;
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

export function checkNatCompatibility({ lanNetworks = [], wanTargets = [], observedState = null } = {}) {
  if (!Array.isArray(lanNetworks) || lanNetworks.length === 0 || !Array.isArray(wanTargets) || wanTargets.length === 0) {
    return {
      ready: false,
      divergent: false,
      reason: "Configure redes LAN e destinos WAN autorizados.",
    };
  }
  if (!observedState || typeof observedState !== "object") {
    return { ready: true, divergent: false, reason: null };
  }
  if (Array.isArray(observedState.wanTargets)) {
    const observedSet = new Set(
      observedState.wanTargets.map(normalizeObservedWanToken).filter(Boolean),
    );
    for (const target of wanTargets) {
      const key = normalizeObservedWanToken(target);
      if (!key || !observedSet.has(key)) {
        return {
          ready: false,
          divergent: true,
          reason: "Destinos WAN configurados divergem do equipamento.",
        };
      }
    }
  }
  if (Array.isArray(observedState.lanNetworks)) {
    const observedCidrs = new Set();
    for (const net of observedState.lanNetworks) {
      try {
        observedCidrs.add(parseCidr(net, { allowHostBits: true }).canonical);
      } catch {
        // Ignore unparseable entries from equipment discovery; check exact below.
      }
    }
    for (const lan of lanNetworks) {
      let canonicalLan = lan;
      try {
        canonicalLan = parseCidr(lan, { allowHostBits: false }).canonical;
      } catch {}
      if (!observedCidrs.has(canonicalLan)) {
        return {
          ready: false,
          divergent: true,
          reason: "Redes LAN configuradas divergem do equipamento.",
        };
      }
    }
  }
  return { ready: true, divergent: false, reason: null };
}
