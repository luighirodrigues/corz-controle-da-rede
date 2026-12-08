import {
  ipInAnyCidr,
  ipInCidr,
  isForbiddenTargetIp,
  normalizeWanComparable,
  parseCidr,
  parseIpAddress,
} from "../operation-validation.mjs";

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_VERIFY_POLL_MS = 25;
const MAX_VERIFY_INVALID_WAIT_MS = 1200;
const MAX_VERIFY_MISSING_WAIT_MS = 100;
// RouterOS 7.24.7 (hEX da bancada) responde 204 ao DELETE de uma conexão, mas a entrada
// continua aparecendo na tabela por mais 0,3–0,7 s. O verify relê a tabela por até alguns
// segundos antes de concluir que alguma entrada do snapshot ficou.
const DEFAULT_CONNTRACK_VERIFY_POLL_MS = 400;
const MAX_CONNTRACK_VERIFY_WAIT_MS = 3000;

const TAG_PREFIX = "corz-panel:";
const SAFE_INTERFACE_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const VALID_PORT_TOKEN_RE = /^[0-9,\-\s]+$/;

const RECOGNIZED_CODES = new Set([
  "NO_ROUTE",
  "IDENTITY_MISMATCH",
  "AUTH_FAILED",
  "UNSUPPORTED_VERSION",
  "TIMEOUT",
  "RULE_CONFLICT",
  "DMZ_CONFLICT",
  "TOPOLOGY_MISMATCH",
  "PRECONDITION_FAILED",
  "RULE_NOT_FOUND",
]);

function makeOpError(code, message, { preSend = false } = {}) {
  const err = new Error(message);
  err.code = code;
  err.preSend = Boolean(preSend);
  return err;
}

function sanitizeRemoteError(error, { allowPreSend, fallbackCode = "CONNECTION_ERROR" } = {}) {
  const rawCode = String(error?.code ?? error?.statusCode ?? "").toUpperCase();
  const status = Number(error?.status ?? error?.statusCode ?? error?.httpStatus);
  let code = fallbackCode;
  let message = "Falha na comunicação com o equipamento RouterOS.";

  if (
    error?.name === "AbortError" ||
    rawCode === "ABORT_ERR" ||
    rawCode === "ETIMEDOUT" ||
    rawCode === "TIMEOUT" ||
    status === 408 ||
    status === 504
  ) {
    code = "TIMEOUT";
    message = "Tempo limite esgotado ao comunicar com o equipamento RouterOS.";
  } else if (status === 401 || status === 403 || rawCode === "AUTH_FAILED") {
    code = "AUTH_FAILED";
    message = "Falha de autenticação ao comunicar com o equipamento RouterOS.";
  } else if (
    status === 502 ||
    status === 503 ||
    ["EHOSTUNREACH", "ENETUNREACH", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "NO_ROUTE"].includes(
      rawCode,
    )
  ) {
    code = "NO_ROUTE";
    message = "Sem rota ou serviço indisponível no equipamento RouterOS.";
  } else if (RECOGNIZED_CODES.has(rawCode)) {
    code = rawCode;
    message =
      typeof error?.message === "string" && error.message && error.message.length <= 200
        ? error.message
        : "Pré-condição ou conflito detectado no equipamento RouterOS.";
  }

  return makeOpError(code, message, { preSend: Boolean(allowPreSend) });
}

function asBool(value) {
  if (value === true) return true;
  if (typeof value === "string") return value.trim().toLowerCase() === "true";
  return false;
}

function isDisabled(rule) {
  return asBool(rule?.disabled);
}

function isInvalid(rule) {
  return asBool(rule?.invalid);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function assertTableArray(value, label, { preSend = true } = {}) {
  if (!Array.isArray(value) || value.some((item) => !isPlainObject(item))) {
    throw makeOpError(
      "PRECONDITION_FAILED",
      `Resposta inválida da tabela RouterOS (${label}).`,
      { preSend },
    );
  }
  return value;
}

function hasNonEmptyField(obj, key) {
  const val = obj?.[key];
  return val !== undefined && val !== null && String(val).trim() !== "";
}

const COMMON_RULE_METADATA_KEYS = new Set([
  ".id",
  "chain",
  "action",
  "comment",
  "disabled",
  "invalid",
  "dynamic",
  "bytes",
  "packets",
  "log",
  "log-prefix",
  "hw-offload",
  "place-before",
]);

const NAT_ALLOWED_RULE_KEYS = new Set([
  ...COMMON_RULE_METADATA_KEYS,
  "protocol",
  "in-interface",
  "dst-address",
  "dst-port",
  "to-addresses",
  "to-ports",
]);

const FORWARD_ACCEPT_ALLOWED_KEYS = new Set([
  ...COMMON_RULE_METADATA_KEYS,
  "connection-state",
  "connection-nat-state",
  "in-interface",
  "dst-address",
  "protocol",
  "dst-port",
]);

const INPUT_ACCEPT_ALLOWED_KEYS = new Set([
  ...COMMON_RULE_METADATA_KEYS,
  "connection-state",
  "in-interface",
  "dst-address",
  "protocol",
  "dst-port",
]);

const INPUT_TOTAL_DROP_ALLOWED_KEYS = new Set([
  ...COMMON_RULE_METADATA_KEYS,
  "reject-with",
  "in-interface",
  "dst-address",
  "protocol",
]);

function hasOnlyAllowedNonEmptyKeys(rule, allowedKeys) {
  for (const key of Object.keys(rule)) {
    if (!allowedKeys.has(key) && hasNonEmptyField(rule, key)) {
      return false;
    }
  }
  return true;
}

const NON_TCP_UDP_PROTOCOLS = new Set([
  "icmp",
  "1",
  "igmp",
  "2",
  "gre",
  "47",
  "esp",
  "50",
  "ah",
  "51",
  "icmpv6",
  "58",
  "sctp",
  "132",
]);

function normalizeSingleProtocolToken(token) {
  if (token === "6" || token === "tcp") return "tcp";
  if (token === "17" || token === "udp") return "udp";
  if (token === "1" || token === "icmp") return "icmp";
  return token;
}

function parseProtocolSpec(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return {
      kind: "all",
      matchesTcp: true,
      matchesUdp: true,
      negated: false,
      ambiguous: false,
      normalizedForReport: "all",
    };
  }
  const clean = String(raw).trim().toLowerCase();
  if (clean === "all" || clean === "any" || clean === "*") {
    return {
      kind: "all",
      matchesTcp: true,
      matchesUdp: true,
      negated: false,
      ambiguous: false,
      normalizedForReport: "all",
    };
  }
  if (clean === "tcp/udp" || clean === "tcp+udp" || clean === "both") {
    return {
      kind: "tcp_udp",
      matchesTcp: true,
      matchesUdp: true,
      negated: false,
      ambiguous: false,
      normalizedForReport: "all",
    };
  }
  if (clean.startsWith("!")) {
    const inner = normalizeSingleProtocolToken(clean.slice(1).trim());
    if (!inner || inner.includes(",") || inner.startsWith("!")) {
      return {
        kind: "ambiguous",
        matchesTcp: true,
        matchesUdp: true,
        negated: true,
        ambiguous: true,
        normalizedForReport: "all",
      };
    }
    const matchesTcp = inner !== "tcp";
    const matchesUdp = inner !== "udp";
    return {
      kind: `not_${inner}`,
      matchesTcp,
      matchesUdp,
      negated: true,
      ambiguous: false,
      normalizedForReport:
        matchesTcp && matchesUdp
          ? "all"
          : matchesTcp
            ? "tcp"
            : matchesUdp
              ? "udp"
              : "other",
    };
  }
  const norm = normalizeSingleProtocolToken(clean);
  if (norm === "tcp") {
    return {
      kind: "tcp",
      matchesTcp: true,
      matchesUdp: false,
      negated: false,
      ambiguous: false,
      normalizedForReport: "tcp",
    };
  }
  if (norm === "udp") {
    return {
      kind: "udp",
      matchesTcp: false,
      matchesUdp: true,
      negated: false,
      ambiguous: false,
      normalizedForReport: "udp",
    };
  }
  if (NON_TCP_UDP_PROTOCOLS.has(norm)) {
    return {
      kind: norm,
      matchesTcp: false,
      matchesUdp: false,
      negated: false,
      ambiguous: false,
      normalizedForReport: norm,
    };
  }
  return {
    kind: "ambiguous",
    matchesTcp: true,
    matchesUdp: true,
    negated: false,
    ambiguous: true,
    normalizedForReport: "all",
  };
}

function protoSpecsOverlap(spec, targetProtocol) {
  if (targetProtocol === "tcp") return spec.matchesTcp;
  if (targetProtocol === "udp") return spec.matchesUdp;
  return true;
}

const KNOWN_CONN_STATES = new Set(["new", "established", "related", "invalid", "untracked"]);

function parseConnectionState(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return { mayMatchNew: true, guaranteedNew: true };
  }
  const tokens = String(raw)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0) {
    return { mayMatchNew: true, guaranteedNew: true };
  }
  const positives = [];
  const negatives = [];
  for (const tok of tokens) {
    if (tok.startsWith("!")) {
      const inner = tok.slice(1).trim();
      if (!KNOWN_CONN_STATES.has(inner)) {
        return { mayMatchNew: true, guaranteedNew: false };
      }
      negatives.push(inner);
    } else {
      if (!KNOWN_CONN_STATES.has(tok)) {
        return { mayMatchNew: true, guaranteedNew: false };
      }
      positives.push(tok);
    }
  }
  if (positives.length > 0 && negatives.length > 0) {
    return { mayMatchNew: true, guaranteedNew: false };
  }
  if (negatives.length > 0) {
    return {
      mayMatchNew: !negatives.includes("new"),
      guaranteedNew: false,
    };
  }
  const includesNew = positives.includes("new");
  return {
    mayMatchNew: includesNew,
    guaranteedNew: includesNew,
  };
}

function connectionNatStateMayMatchDstnat(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return true;
  }
  const tokens = String(raw)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0) return true;
  if (tokens.every((t) => t.startsWith("!")) && tokens.includes("!dstnat")) {
    return false;
  }
  return true;
}

function buildPortForwardTag({ wan, protocol, externalPort, internalIp, internalPort }) {
  return `${TAG_PREFIX}pf:v1;wan=${encodeURIComponent(wan)};proto=${protocol};ext=${externalPort};ip=${internalIp};int=${internalPort}`;
}

function buildDmzTag({ wan, internalIp }) {
  return `${TAG_PREFIX}dmz:v1;wan=${encodeURIComponent(wan)};ip=${internalIp}`;
}

function buildDmzMgmtExcludeTag({ wan, port, host = "" }) {
  return `${TAG_PREFIX}dmz-mgmt-exclude:v1;wan=${encodeURIComponent(wan)};port=${port};host=${encodeURIComponent(host)}`;
}

function parseManagedTag(comment) {
  if (typeof comment !== "string" || !comment.startsWith(TAG_PREFIX)) return null;
  const parts = comment.split(";");
  const header = parts[0];
  const kv = {};
  for (let i = 1; i < parts.length; i += 1) {
    const eq = parts[i].indexOf("=");
    if (eq <= 0) return null;
    const key = parts[i].slice(0, eq);
    const rawVal = parts[i].slice(eq + 1);
    try {
      kv[key] = decodeURIComponent(rawVal);
    } catch {
      return null;
    }
  }
  if (header === `${TAG_PREFIX}pf:v1`) {
    const ext = Number(kv.ext);
    const intPort = Number(kv.int);
    if (
      !kv.wan ||
      !["tcp", "udp"].includes(kv.proto) ||
      !Number.isInteger(ext) ||
      !Number.isInteger(intPort) ||
      !kv.ip
    ) {
      return null;
    }
    return {
      kind: "pf",
      wan: kv.wan,
      protocol: kv.proto,
      externalPort: ext,
      internalIp: kv.ip,
      internalPort: intPort,
    };
  }
  if (header === `${TAG_PREFIX}dmz:v1`) {
    if (!kv.wan || !kv.ip) return null;
    return { kind: "dmz", wan: kv.wan, internalIp: kv.ip };
  }
  if (header === `${TAG_PREFIX}dmz-mgmt-exclude:v1`) {
    const port = Number(kv.port);
    if (!kv.wan || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { kind: "dmz-mgmt-exclude", wan: kv.wan, port, host: kv.host ?? "" };
  }
  return null;
}

function classifyWanTarget(rawWan, { preSend = true } = {}) {
  if (typeof rawWan !== "string") {
    throw makeOpError("TOPOLOGY_MISMATCH", "Alvo WAN inválido.", { preSend });
  }
  const trimmed = rawWan.trim();
  if (!trimmed || trimmed.length > 128 || /[\x00-\x20\x7f]/.test(trimmed)) {
    throw makeOpError("TOPOLOGY_MISMATCH", "Alvo WAN inválido.", { preSend });
  }
  const ip = parseIpAddress(trimmed);
  if (ip) {
    if (ip.family !== 4 || isForbiddenTargetIp(ip)) {
      throw makeOpError("TOPOLOGY_MISMATCH", "WAN exige endereço IPv4 válido ou interface.", {
        preSend,
      });
    }
    return {
      kind: "ip",
      comparable: ip.normalized,
      routerAddress: ip.normalized,
    };
  }
  if (trimmed.includes("/")) {
    const cidr = parseCidr(trimmed);
    if (!cidr || cidr.family !== 4 || cidr.prefix !== 32) {
      throw makeOpError(
        "TOPOLOGY_MISMATCH",
        "Sub-rede WAN ambígua; informe interface ou IP IPv4 único.",
        { preSend },
      );
    }
    const hostIp = parseIpAddress(trimmed.slice(0, trimmed.indexOf("/")));
    if (!hostIp || isForbiddenTargetIp(hostIp)) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Alvo WAN IPv4 inválido.", { preSend });
    }
    return {
      kind: "ip",
      comparable: normalizeWanComparable(trimmed),
      routerAddress: hostIp.normalized,
    };
  }
  if (!SAFE_INTERFACE_RE.test(trimmed) || trimmed.startsWith("!")) {
    throw makeOpError("TOPOLOGY_MISMATCH", "Nome de interface WAN inválido ou ambíguo.", {
      preSend,
    });
  }
  return {
    kind: "interface",
    comparable: trimmed,
    interfaceName: trimmed,
  };
}

function normalizeIpv4LanList(rawList) {
  if (!Array.isArray(rawList)) return null;
  const out = [];
  for (const item of rawList) {
    const cidr = parseCidr(item);
    if (!cidr || cidr.family !== 4) return null;
    out.push(cidr.normalized);
  }
  return out;
}

function normalizeWanTargetList(rawList) {
  if (!Array.isArray(rawList)) return null;
  const out = [];
  for (const item of rawList) {
    const norm = normalizeWanComparable(item);
    if (!norm) return null;
    if (parseIpAddress(norm)?.family === 6) return null;
    if (norm.includes("/")) {
      const cidr = parseCidr(norm);
      if (!cidr || cidr.family !== 4) return null;
    }
    out.push(norm);
  }
  return out;
}

function isLoopbackIpv4(ipStr) {
  const parsed = parseIpAddress(ipStr);
  if (!parsed || parsed.family !== 4) return false;
  return Number((parsed.value >> 24n) & 0xffn) === 127;
}

function isLoopbackCidr(cidr) {
  if (!cidr || cidr.family !== 4) return false;
  return Number((cidr.network >> 24n) & 0xffn) === 127 && cidr.prefix >= 8;
}

function parseDstAddressSpec(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return { kind: "any" };
  }
  const str = String(raw).trim();
  if (str.startsWith("!")) {
    const inner = str.slice(1).trim();
    const ip = parseIpAddress(inner);
    if (ip && ip.family === 4) {
      return { kind: "not_ip", ip: ip.normalized };
    }
    if (inner.includes("/")) {
      const cidr = parseCidr(inner);
      if (!cidr || cidr.family !== 4) return { kind: "ambiguous" };
      if (cidr.prefix === 32) {
        const hostIp = parseIpAddress(inner.slice(0, inner.indexOf("/")));
        return hostIp ? { kind: "not_ip", ip: hostIp.normalized } : { kind: "ambiguous" };
      }
      return { kind: "not_cidr", cidr };
    }
    return { kind: "ambiguous" };
  }
  if (str.includes("-") || str.includes(",")) {
    return { kind: "ambiguous" };
  }
  if (str.includes("/")) {
    const cidr = parseCidr(str);
    if (!cidr || cidr.family !== 4) return { kind: "ambiguous" };
    if (isLoopbackCidr(cidr)) return { kind: "loopback" };
    if (cidr.prefix === 32) {
      const hostIp = parseIpAddress(str.slice(0, str.indexOf("/")));
      if (!hostIp) return { kind: "ambiguous" };
      return isLoopbackIpv4(hostIp.normalized)
        ? { kind: "loopback" }
        : { kind: "ip", ip: hostIp.normalized };
    }
    return { kind: "cidr", cidr };
  }
  const ip = parseIpAddress(str);
  if (ip && ip.family === 4) {
    return isLoopbackIpv4(ip.normalized)
      ? { kind: "loopback" }
      : { kind: "ip", ip: ip.normalized };
  }
  return { kind: "ambiguous" };
}

function parseInInterfaceSpec(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return { kind: "any" };
  }
  const str = String(raw).trim();
  if (str.startsWith("!")) {
    const inner = str.slice(1).trim();
    if (!inner || inner.includes(",") || inner.includes("*")) {
      return { kind: "ambiguous" };
    }
    return { kind: "not_interface", interfaceName: inner };
  }
  if (str.includes("*")) {
    return { kind: "ambiguous" };
  }
  if (str.includes(",")) {
    const parts = str.split(",").map((s) => s.trim());
    if (parts.some((p) => !p || p.startsWith("!") || p.includes("*"))) {
      return { kind: "ambiguous" };
    }
    return { kind: "interface_list_inline", interfaces: parts };
  }
  return { kind: "interface", interfaceName: str };
}

function parsePortListOrRange(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    return { kind: "all", allPorts: true, items: [] };
  }
  const str = String(raw).trim();
  if (str.startsWith("!") || !VALID_PORT_TOKEN_RE.test(str)) {
    return { kind: "ambiguous", allPorts: true, items: [] };
  }
  const segments = str.split(",").map((s) => s.trim());
  if (segments.some((s) => !s)) {
    return { kind: "ambiguous", allPorts: true, items: [] };
  }
  const items = [];
  for (const seg of segments) {
    if (/^\d{1,5}$/.test(seg)) {
      const port = Number(seg);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { kind: "ambiguous", allPorts: true, items: [] };
      }
      items.push({ port });
    } else if (/^(\d{1,5})-(\d{1,5})$/.test(seg)) {
      const [aRaw, bRaw] = seg.split("-");
      const start = Number(aRaw);
      const end = Number(bRaw);
      if (
        !Number.isInteger(start) ||
        !Number.isInteger(end) ||
        start < 1 ||
        end > 65535 ||
        start > end
      ) {
        return { kind: "ambiguous", allPorts: true, items: [] };
      }
      items.push({ start, end });
    } else {
      return { kind: "ambiguous", allPorts: true, items: [] };
    }
  }
  return { kind: "ports", allPorts: false, items };
}

function parseDstPortSpec(rule) {
  if (hasNonEmptyField(rule, "port")) {
    return { kind: "ambiguous", allPorts: true, items: [] };
  }
  return parsePortListOrRange(rule["dst-port"]);
}

function portSpecCoversPort(spec, targetPort) {
  if (spec.kind === "all" || spec.kind === "ambiguous") return true;
  return spec.items.some((item) =>
    item.port !== undefined
      ? item.port === targetPort
      : targetPort >= item.start && targetPort <= item.end,
  );
}

function portSpecCoversAllPorts(spec) {
  if (spec.allPorts || spec.kind === "all" || spec.kind === "ambiguous") {
    return true;
  }
  const intervals = spec.items
    .map((item) =>
      item.port !== undefined ? [item.port, item.port] : [item.start, item.end],
    )
    .sort((a, b) => a[0] - b[0]);
  if (intervals.length === 0) return false;
  let curStart = intervals[0][0];
  let curEnd = intervals[0][1];
  for (let i = 1; i < intervals.length; i += 1) {
    const [nextStart, nextEnd] = intervals[i];
    if (nextStart <= curEnd + 1) {
      curEnd = Math.max(curEnd, nextEnd);
    } else {
      break;
    }
  }
  return curStart <= 1 && curEnd >= 65535;
}

function inIfSpecMatchesWan(inIfSpec, wanSpec, observedTopology) {
  if (inIfSpec.kind === "any" || inIfSpec.kind === "ambiguous") {
    return { matches: true, exact: inIfSpec.kind === "any" && wanSpec.kind === "ip" };
  }
  const targetIf =
    wanSpec.kind === "interface"
      ? wanSpec.interfaceName
      : observedTopology?.wanInterfacesByAddress?.[wanSpec.routerAddress] ?? null;

  if (inIfSpec.kind === "interface") {
    if (targetIf && inIfSpec.interfaceName !== targetIf) {
      return { matches: false, exact: false };
    }
    return {
      matches: true,
      exact: Boolean(targetIf && inIfSpec.interfaceName === targetIf),
    };
  }
  if (inIfSpec.kind === "not_interface") {
    if (targetIf && inIfSpec.interfaceName === targetIf) {
      return { matches: false, exact: false };
    }
    return { matches: true, exact: false };
  }
  if (inIfSpec.kind === "interface_list_inline") {
    if (targetIf && !inIfSpec.interfaces.includes(targetIf)) {
      return { matches: false, exact: false };
    }
    return { matches: true, exact: false };
  }
  return { matches: true, exact: false };
}

function ruleCouldMatchWan(rule, wanSpec, observedTopology) {
  if (!wanSpec) {
    return { matches: true, ambiguous: true };
  }

  const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
  const inIfMatch = inIfSpecMatchesWan(inIfSpec, wanSpec, observedTopology);
  if (!inIfMatch.matches) {
    return { matches: false, ambiguous: false };
  }

  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (dstSpec.kind === "loopback") {
    return { matches: false, ambiguous: false };
  }
  if (dstSpec.kind === "ip") {
    if (wanSpec.kind === "ip") {
      if (dstSpec.ip !== wanSpec.routerAddress) {
        return { matches: false, ambiguous: false };
      }
    } else {
      const knownIfForDst = observedTopology?.wanInterfacesByAddress?.[dstSpec.ip];
      if (knownIfForDst && knownIfForDst !== wanSpec.interfaceName) {
        return { matches: false, ambiguous: false };
      }
      if (
        !hasNonEmptyField(rule, "in-interface") &&
        !hasNonEmptyField(rule, "in-interface-list") &&
        Array.isArray(observedTopology?.wanAddresses) &&
        !observedTopology.wanAddresses.includes(dstSpec.ip)
      ) {
        return { matches: false, ambiguous: false };
      }
    }
  } else if (dstSpec.kind === "cidr") {
    if (wanSpec.kind === "ip" && !ipInCidr(wanSpec.routerAddress, dstSpec.cidr)) {
      return { matches: false, ambiguous: false };
    }
  } else if (dstSpec.kind === "not_ip") {
    if (wanSpec.kind === "ip" && dstSpec.ip === wanSpec.routerAddress) {
      return { matches: false, ambiguous: false };
    }
  } else if (dstSpec.kind === "not_cidr") {
    if (wanSpec.kind === "ip" && ipInCidr(wanSpec.routerAddress, dstSpec.cidr)) {
      return { matches: false, ambiguous: false };
    }
  }

  if (
    hasNonEmptyField(rule, "in-interface-list") ||
    hasNonEmptyField(rule, "dst-address-list")
  ) {
    return { matches: true, ambiguous: true };
  }

  const hasExactWan =
    (wanSpec.kind === "interface" &&
      inIfSpec.kind === "interface" &&
      inIfSpec.interfaceName === wanSpec.interfaceName &&
      dstSpec.kind === "any") ||
    (wanSpec.kind === "ip" &&
      dstSpec.kind === "ip" &&
      dstSpec.ip === wanSpec.routerAddress &&
      inIfMatch.exact);

  return { matches: true, ambiguous: !hasExactWan };
}

function extractRuleWanComparable(rule) {
  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (dstSpec.kind === "ip") return dstSpec.ip;
  const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
  if (inIfSpec.kind === "interface") return inIfSpec.interfaceName;
  return null;
}

function hasAmbiguousTargetModifiers(rule) {
  if (!hasOnlyAllowedNonEmptyKeys(rule, NAT_ALLOWED_RULE_KEYS)) {
    return true;
  }
  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (
    dstSpec.kind === "ambiguous" ||
    dstSpec.kind === "cidr" ||
    dstSpec.kind === "not_cidr" ||
    dstSpec.kind === "loopback"
  ) {
    return true;
  }
  const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
  if (inIfSpec.kind !== "any" && inIfSpec.kind !== "interface") {
    return true;
  }
  const toAddr =
    typeof rule["to-addresses"] === "string" ? rule["to-addresses"].trim() : "";
  if (toAddr && (!parseIpAddress(toAddr) || parseIpAddress(toAddr).family !== 4)) {
    return true;
  }
  return false;
}

function isBlanketDmzCandidate(rule) {
  if (rule.action !== "dst-nat") return false;
  if (parseProtocolSpec(rule.protocol).kind !== "all") return false;
  const portSpec = parseDstPortSpec(rule);
  if (portSpec.kind !== "all") return false;
  if (hasNonEmptyField(rule, "to-ports")) return false;
  return true;
}

function isBroadDstnatRule(entry) {
  if (portSpecCoversAllPorts(entry.portSpec)) return true;
  if (entry.unsupportedAction) return true;
  return false;
}

function isForwardFilterSafe(
  filterRules,
  { wanSpec, observedTopology = null, internalIp, protocol, internalPort },
) {
  // Never return safe before evaluating active invalid flags across the forward chain.
  for (const rule of filterRules) {
    if (rule.chain === "forward" && !isDisabled(rule) && isInvalid(rule)) {
      return { safe: false, reason: "Regra inválida no filtro forward." };
    }
  }

  for (const rule of filterRules) {
    if (rule.chain !== "forward" || isDisabled(rule)) continue;

    const action = String(rule.action ?? "").trim().toLowerCase();
    const connState = parseConnectionState(rule["connection-state"]);
    const natStateRaw = String(rule["connection-nat-state"] ?? "").trim().toLowerCase();
    const protoSpec = parseProtocolSpec(rule.protocol);
    const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
    const dstSpec = parseDstAddressSpec(rule["dst-address"]);

    if (action === "accept") {
      if (!connState.guaranteedNew) continue;
      if (natStateRaw && natStateRaw !== "dstnat") continue;
      if (!hasOnlyAllowedNonEmptyKeys(rule, FORWARD_ACCEPT_ALLOWED_KEYS)) continue;
      if (protoSpec.negated || protoSpec.ambiguous) continue;

      if (inIfSpec.kind !== "any") {
        if (inIfSpec.kind !== "interface") continue;
        const knownTargetIf =
          wanSpec?.kind === "interface"
            ? wanSpec.interfaceName
            : observedTopology?.wanInterfacesByAddress?.[wanSpec?.routerAddress] ?? null;
        if (!knownTargetIf || inIfSpec.interfaceName !== knownTargetIf) continue;
      }

      if (
        dstSpec.kind === "ambiguous" ||
        dstSpec.kind === "not_ip" ||
        dstSpec.kind === "not_cidr" ||
        dstSpec.kind === "loopback"
      ) {
        continue;
      }
      if (dstSpec.kind === "ip" && dstSpec.ip !== internalIp) continue;
      if (dstSpec.kind === "cidr" && !ipInCidr(internalIp, dstSpec.cidr)) continue;

      if (protoSpec.kind !== "all") {
        if (!protocol || !protoSpecsOverlap(protoSpec, protocol)) continue;
      }
      const portSpec = parseDstPortSpec(rule);
      if (portSpec.kind !== "all") {
        if (
          !internalPort ||
          portSpec.kind === "ambiguous" ||
          !portSpecCoversPort(portSpec, internalPort)
        ) {
          continue;
        }
      }
      return { safe: true };
    }

    if (["log", "passthrough", "fasttrack-connection", "add-src-to-address-list", "add-dst-to-address-list"].includes(action)) {
      continue;
    }

    // Blocking / ambiguous actions: drop, reject, tarpit, jump, return, or unknown
    if (!connState.mayMatchNew) continue;
    if (!connectionNatStateMayMatchDstnat(rule["connection-nat-state"])) continue;

    if (!hasNonEmptyField(rule, "in-interface-list")) {
      const inIfMatches = inIfSpecMatchesWan(inIfSpec, wanSpec, observedTopology);
      if (!inIfMatches.matches) continue;
    }

    if (dstSpec.kind === "loopback") continue;
    if (dstSpec.kind === "ip" && dstSpec.ip !== internalIp) continue;
    if (dstSpec.kind === "cidr" && !ipInCidr(internalIp, dstSpec.cidr)) continue;
    if (dstSpec.kind === "not_ip" && dstSpec.ip === internalIp) continue;
    if (dstSpec.kind === "not_cidr" && ipInCidr(internalIp, dstSpec.cidr)) continue;

    if (protocol && !protoSpecsOverlap(protoSpec, protocol)) continue;
    if (!protocol && !protoSpec.matchesTcp && !protoSpec.matchesUdp && !protoSpec.ambiguous && !protoSpec.negated) {
      continue;
    }

    if (internalPort && !hasNonEmptyField(rule, "port")) {
      const portSpec = parseDstPortSpec(rule);
      if (portSpec.kind === "ports" && !portSpecCoversPort(portSpec, internalPort)) {
        continue;
      }
    }

    return {
      safe: false,
      reason: "Filtro forward bloqueia ou é ambíguo para o destino NAT.",
    };
  }
  return { safe: true };
}

function collectInputExposedManagement(filterRules, wanSpec, observedTopology) {
  const exposedPorts = new Set();
  let unboundedWanInput = false;

  for (const rule of filterRules) {
    if (rule.chain === "input" && !isDisabled(rule) && isInvalid(rule)) {
      return { exposedPorts, unboundedWanInput: true };
    }
  }

  for (const rule of filterRules) {
    if (rule.chain !== "input" || isDisabled(rule)) continue;
    const action = String(rule.action ?? "").trim().toLowerCase();
    const connState = parseConnectionState(rule["connection-state"]);
    if (!connState.mayMatchNew) continue;

    if (["log", "add-src-to-address-list", "add-dst-to-address-list"].includes(action)) {
      continue;
    }

    if (action === "drop" || action === "reject" || action === "tarpit") {
      const onlyDropKeys = hasOnlyAllowedNonEmptyKeys(rule, INPUT_TOTAL_DROP_ALLOWED_KEYS);
      const protoSpec = parseProtocolSpec(rule.protocol);
      const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
      const dstSpec = parseDstAddressSpec(rule["dst-address"]);
      const inIfTotalForWan =
        inIfSpec.kind === "any" ||
        (inIfSpec.kind === "interface" &&
          ((wanSpec?.kind === "interface" && inIfSpec.interfaceName === wanSpec.interfaceName) ||
            (wanSpec?.kind === "ip" &&
              observedTopology?.wanInterfacesByAddress?.[wanSpec.routerAddress] === inIfSpec.interfaceName)));
      const dstTotalForWan =
        dstSpec.kind === "any" ||
        (wanSpec?.kind === "ip" &&
          dstSpec.kind === "ip" &&
          dstSpec.ip === wanSpec.routerAddress);
      const broadDrop =
        onlyDropKeys &&
        protoSpec.kind === "all" &&
        inIfTotalForWan &&
        dstTotalForWan;
      if (broadDrop) break;
      continue;
    }

    const wanMatch = ruleCouldMatchWan(rule, wanSpec, observedTopology);
    if (action !== "accept") {
      // jump, return, passthrough or unknown actions that can reach WAN must block.
      if (wanMatch.matches) {
        unboundedWanInput = true;
      }
      continue;
    }

    const protoSpec = parseProtocolSpec(rule.protocol);
    if (protoSpec.kind === "icmp") continue;
    if (!wanMatch.matches) continue;

    if (
      !connState.guaranteedNew ||
      !hasOnlyAllowedNonEmptyKeys(rule, INPUT_ACCEPT_ALLOWED_KEYS) ||
      protoSpec.kind !== "tcp"
    ) {
      unboundedWanInput = true;
      continue;
    }

    const inIfSpec = parseInInterfaceSpec(rule["in-interface"]);
    const dstSpec = parseDstAddressSpec(rule["dst-address"]);
    if (
      (inIfSpec.kind !== "any" && inIfSpec.kind !== "interface") ||
      (dstSpec.kind !== "any" && dstSpec.kind !== "ip")
    ) {
      unboundedWanInput = true;
      continue;
    }

    const portSpec = parseDstPortSpec(rule);
    if (portSpec.kind !== "ports") {
      unboundedWanInput = true;
      continue;
    }
    for (const item of portSpec.items) {
      if (item.port === undefined || exposedPorts.size >= 4) {
        unboundedWanInput = true;
      } else {
        exposedPorts.add(item.port);
      }
    }
  }

  return { exposedPorts, unboundedWanInput };
}

function buildManagementContext({
  optionsMgmt,
  observedTopology,
  filterRules,
  wanSpec,
}) {
  const rawHost = optionsMgmt.managementHost ?? observedTopology?.managementHost ?? null;
  const parsedHost = rawHost ? parseIpAddress(String(rawHost)) : null;
  const mgmtHost = parsedHost?.family === 4 ? parsedHost.normalized : null;

  const rawPort = optionsMgmt.managementPort ?? observedTopology?.managementPort ?? null;
  const mgmtPort =
    Number.isInteger(Number(rawPort)) && Number(rawPort) >= 1 && Number(rawPort) <= 65535
      ? Number(rawPort)
      : null;

  const wanAddresses = Array.isArray(observedTopology?.wanAddresses)
    ? observedTopology.wanAddresses
    : null;
  const mgmtOnWan =
    observedTopology?.managementOnWan === true ||
    (observedTopology?.managementInterface &&
      wanSpec.kind === "interface" &&
      observedTopology.managementInterface === wanSpec.interfaceName) ||
    (mgmtHost && wanSpec.kind === "ip" && mgmtHost === wanSpec.routerAddress) ||
    (mgmtHost && wanAddresses && wanAddresses.includes(mgmtHost));

  const { exposedPorts, unboundedWanInput } = collectInputExposedManagement(
    filterRules,
    wanSpec,
    observedTopology,
  );

  const requiredExcludePorts = new Set(exposedPorts);
  if (mgmtPort && (mgmtOnWan || (wanSpec.kind === "interface" && mgmtHost && observedTopology?.managementIsolated !== true && !(wanAddresses && !wanAddresses.includes(mgmtHost))))) {
    requiredExcludePorts.add(mgmtPort);
  }

  return {
    mgmtHost,
    mgmtPort,
    mgmtOnWan: Boolean(mgmtOnWan),
    wanAddresses,
    requiredExcludePorts,
    unboundedWanInput,
    managementUnsafeFlag: observedTopology?.managementSafe === false,
  };
}

function computeUseNegativeMgmtDst(wanSpec, mgmt) {
  return Boolean(
    wanSpec.kind === "interface" &&
      mgmt.mgmtHost &&
      !mgmt.mgmtOnWan &&
      Array.isArray(mgmt.wanAddresses) &&
      !mgmt.wanAddresses.includes(mgmt.mgmtHost),
  );
}

function ruleMatchesExactWanScope(rule, wanSpec, { negatedHost = null } = {}) {
  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (wanSpec.kind === "ip") {
    return (
      !negatedHost &&
      dstSpec.kind === "ip" &&
      dstSpec.ip === wanSpec.routerAddress &&
      !hasNonEmptyField(rule, "in-interface")
    );
  }
  const inIfMatches =
    String(rule["in-interface"] ?? "").trim() === wanSpec.interfaceName;
  if (!inIfMatches) return false;
  if (negatedHost) {
    return dstSpec.kind === "not_ip" && dstSpec.ip === negatedHost;
  }
  return dstSpec.kind === "any";
}

function isValidMgmtExcludeRule(
  ex,
  { wanSpec, port, maxIndex = Infinity, activeSpecificRules = [], blanketDmzs = [] },
) {
  if (!ex || ex.tag.wan !== wanSpec.comparable || ex.tag.port !== port) return false;
  if (ex.index >= maxIndex) return false;
  const rule = ex.rule;
  if (String(rule.action ?? "").trim().toLowerCase() !== "accept") return false;
  if (parseProtocolSpec(rule.protocol).kind !== "tcp") return false;
  if (String(rule["dst-port"] ?? "").trim() !== String(port)) return false;
  if (hasNonEmptyField(rule, "to-addresses") || hasNonEmptyField(rule, "to-ports")) {
    return false;
  }
  if (!ruleMatchesExactWanScope(rule, wanSpec)) return false;
  if (hasAmbiguousTargetModifiers(rule)) return false;

  const shadowedBySpecific = activeSpecificRules.some(
    (s) =>
      s.index < ex.index &&
      s.wanMatch.matches &&
      s.protoSpec.matchesTcp &&
      portSpecCoversPort(s.portSpec, port),
  );
  if (shadowedBySpecific) return false;

  const shadowedByDmz = blanketDmzs.some(
    (d) => d.matchesTargetWan && d.index < ex.index,
  );
  return !shadowedByDmz;
}

// ---------------------------------------------------------------------------
// Regras gerenciadas: localizar com exatidão antes de remover.
//
// Uma regra só é do painel quando o comentário `corz-panel:` e os campos da
// regra dizem a mesma coisa. Comentário sem campos coerentes, ou campos
// idênticos sem comentário, nunca são tratados como regra do painel.
// ---------------------------------------------------------------------------

function isActiveStaticRule(rule) {
  return !isDisabled(rule) && !isInvalid(rule) && !asBool(rule?.dynamic);
}

function managedWanSpec(rawWan) {
  try {
    return classifyWanTarget(rawWan, { preSend: true });
  } catch {
    return null;
  }
}

function resolveManagementHost(rawHost) {
  const parsed = rawHost ? parseIpAddress(String(rawHost)) : null;
  return parsed?.family === 4 ? parsed.normalized : null;
}

function isExactManagedPortForward(rule, wanSpec, params) {
  if (rule.chain !== "dstnat" || !isActiveStaticRule(rule)) return false;
  const { protocol, externalPort, internalIp, internalPort } = params;
  if (
    rule.comment !==
    buildPortForwardTag({ wan: wanSpec.comparable, protocol, externalPort, internalIp, internalPort })
  ) {
    return false;
  }
  return (
    String(rule.action ?? "").trim().toLowerCase() === "dst-nat" &&
    parseProtocolSpec(rule.protocol).kind === protocol &&
    ruleMatchesExactWanScope(rule, wanSpec) &&
    String(rule["dst-port"] ?? "").trim() === String(externalPort) &&
    parseIpAddress(rule["to-addresses"])?.normalized === internalIp &&
    String(rule["to-ports"] ?? "").trim() === String(internalPort) &&
    !hasAmbiguousTargetModifiers(rule)
  );
}

function findManagedPortForward(natRules, wanSpec, params) {
  const expectedTag = buildPortForwardTag({
    wan: wanSpec.comparable,
    protocol: params.protocol,
    externalPort: params.externalPort,
    internalIp: params.internalIp,
    internalPort: params.internalPort,
  });
  const tagged = natRules.filter((r) => r.chain === "dstnat" && r.comment === expectedTag);
  return {
    tag: expectedTag,
    tagged,
    exact: tagged.filter((r) => isExactManagedPortForward(r, wanSpec, params)),
  };
}

function isExactManagedDmz(rule, wanSpec, internalIp, mgmtHost) {
  if (rule.chain !== "dstnat" || !isActiveStaticRule(rule)) return false;
  if (rule.comment !== buildDmzTag({ wan: wanSpec.comparable, internalIp })) return false;
  if (!isBlanketDmzCandidate(rule) || hasAmbiguousTargetModifiers(rule)) return false;
  if (parseIpAddress(rule["to-addresses"])?.normalized !== internalIp) return false;
  return (
    ruleMatchesExactWanScope(rule, wanSpec) ||
    Boolean(
      mgmtHost &&
        wanSpec.kind === "interface" &&
        ruleMatchesExactWanScope(rule, wanSpec, { negatedHost: mgmtHost }),
    )
  );
}

function findManagedDmz(natRules, wanSpec, internalIp, mgmtHost) {
  const expectedTag = buildDmzTag({ wan: wanSpec.comparable, internalIp });
  const tagged = natRules.filter((r) => r.chain === "dstnat" && r.comment === expectedTag);
  return {
    tag: expectedTag,
    tagged,
    exact: tagged.filter((r) => isExactManagedDmz(r, wanSpec, internalIp, mgmtHost)),
  };
}

function isExactManagedMgmtExclude(rule, wanSpec) {
  if (rule.chain !== "dstnat" || !isActiveStaticRule(rule)) return false;
  const tag = parseManagedTag(rule.comment);
  if (tag?.kind !== "dmz-mgmt-exclude" || tag.wan !== wanSpec.comparable || tag.host !== "") {
    return false;
  }
  if (rule.comment !== buildDmzMgmtExcludeTag({ wan: wanSpec.comparable, port: tag.port })) {
    return false;
  }
  return (
    String(rule.action ?? "").trim().toLowerCase() === "accept" &&
    parseProtocolSpec(rule.protocol).kind === "tcp" &&
    String(rule["dst-port"] ?? "").trim() === String(tag.port) &&
    !hasNonEmptyField(rule, "to-addresses") &&
    !hasNonEmptyField(rule, "to-ports") &&
    ruleMatchesExactWanScope(rule, wanSpec) &&
    !hasAmbiguousTargetModifiers(rule)
  );
}

// Outra DMZ ativa que possa valer para a mesma WAN: a exceção da porta de gerência
// só pode sair quando nenhuma DMZ restar, senão a gerência ficaria exposta.
function findOtherActiveDmz(natRules, wanSpec, observedTopology, targetRule = null) {
  return natRules.filter(
    (rule) =>
      rule !== targetRule &&
      rule.chain === "dstnat" &&
      !isDisabled(rule) &&
      isBlanketDmzCandidate(rule) &&
      ruleCouldMatchWan(rule, wanSpec, observedTopology).matches,
  );
}

// Lista as regras criadas pelo painel nas WAN cadastradas. Regras com a marca do
// painel que não conferem (campos alterados, desativadas, duplicadas, WAN não
// cadastrada) não são listadas e entram apenas na contagem `divergent`.
function collectManagedRules(natRules, { wanTargets, mgmtHost = null }) {
  const portForwards = [];
  const dmz = [];
  let divergent = 0;
  const commentCount = new Map();
  for (const rule of natRules) {
    if (rule.chain === "dstnat" && typeof rule.comment === "string" && rule.comment.startsWith(TAG_PREFIX)) {
      commentCount.set(rule.comment, (commentCount.get(rule.comment) ?? 0) + 1);
    }
  }

  for (const rule of natRules) {
    if (rule.chain !== "dstnat") continue;
    if (typeof rule.comment !== "string" || !rule.comment.startsWith(TAG_PREFIX)) continue;
    const tag = parseManagedTag(rule.comment);
    if (!tag) {
      divergent += 1;
      continue;
    }
    if (tag.kind === "dmz-mgmt-exclude") continue;

    const wanSpec = managedWanSpec(tag.wan);
    const listable =
      wanSpec &&
      wanTargets.includes(wanSpec.comparable) &&
      commentCount.get(rule.comment) === 1 &&
      (tag.kind === "pf"
        ? isExactManagedPortForward(rule, wanSpec, tag)
        : isExactManagedDmz(rule, wanSpec, tag.internalIp, mgmtHost));
    if (!listable) {
      divergent += 1;
      continue;
    }
    if (tag.kind === "pf") {
      portForwards.push({
        protocol: tag.protocol,
        externalPort: tag.externalPort,
        internalIp: tag.internalIp,
        internalPort: tag.internalPort,
        wan: wanSpec.comparable,
      });
    } else {
      dmz.push({ internalIp: tag.internalIp, wan: wanSpec.comparable });
    }
  }

  portForwards.sort(
    (a, b) =>
      a.wan.localeCompare(b.wan) ||
      a.protocol.localeCompare(b.protocol) ||
      a.externalPort - b.externalPort,
  );
  dmz.sort((a, b) => a.wan.localeCompare(b.wan) || a.internalIp.localeCompare(b.internalIp));
  return { portForwards, dmz, divergent };
}

function analyzeDstnat(natRules, { wanSpec, observedTopology }) {
  const portForwards = [];
  const blanketDmzs = [];
  const mgmtExcludeRules = [];
  const activeSpecificRules = [];
  const activeAcceptRules = [];

  for (let index = 0; index < natRules.length; index += 1) {
    const rule = natRules[index];
    if (rule.chain !== "dstnat") continue;
    const disabled = isDisabled(rule);
    if (!disabled && isInvalid(rule)) {
      return { invalidRule: rule };
    }

    const action = String(rule.action ?? "").trim().toLowerCase();
    const tag = parseManagedTag(rule.comment);

    if (!disabled && action === "jump") {
      if (ruleCouldMatchWan(rule, wanSpec, observedTopology).matches) {
        return { jumpConflict: rule };
      }
      continue;
    }

    const wanMatch = ruleCouldMatchWan(rule, wanSpec, observedTopology);
    const normalizedRuleWan = wanMatch.matches
      ? wanMatch.ambiguous
        ? null
        : wanSpec?.comparable ?? extractRuleWanComparable(rule)
      : extractRuleWanComparable(rule);
    const protoSpec = parseProtocolSpec(rule.protocol);
    const protoForReport = protoSpec.normalizedForReport;
    const portSpec = parseDstPortSpec(rule);

    if (tag?.kind === "dmz-mgmt-exclude") {
      if (!disabled) {
        mgmtExcludeRules.push({ index, rule, tag, wanMatch, portSpec });
      }
      if (action === "accept" && !portSpecCoversAllPorts(portSpec)) {
        continue;
      }
    }

    if (action === "log" || (action === "passthrough" && String(rule.passthrough ?? "yes") !== "no")) {
      continue;
    }

    if (!disabled && isBlanketDmzCandidate(rule)) {
      const toIp = parseIpAddress(rule["to-addresses"]);
      const invalidBlanket =
        !toIp ||
        toIp.family !== 4 ||
        isForbiddenTargetIp(toIp) ||
        hasAmbiguousTargetModifiers(rule);
      blanketDmzs.push({
        index,
        rule,
        wan: normalizedRuleWan,
        matchesTargetWan: wanMatch.matches,
        internalIp: toIp?.family === 4 ? toIp.normalized : null,
        managed: tag?.kind === "dmz",
        tag,
        invalidBlanket,
      });
      continue;
    }

    if (!disabled && action === "accept") {
      activeAcceptRules.push({ index, rule, wanMatch, protoSpec, portSpec });
      if (wanMatch.matches) {
        if (portSpecCoversAllPorts(portSpec)) {
          portForwards.push({
            id: rule[".id"] ?? null,
            enabled: true,
            wan: normalizedRuleWan,
            protocol: protoForReport,
            allPorts: true,
            conflict: true,
          });
        } else {
          for (const item of portSpec.items) {
            portForwards.push({
              id: rule[".id"] ?? null,
              enabled: true,
              wan: normalizedRuleWan,
              protocol: protoForReport,
              ...(item.port !== undefined
                ? { externalPort: item.port }
                : { externalPortStart: item.start, externalPortEnd: item.end }),
              conflict: true,
            });
          }
        }
      }
      continue;
    }

    const unsupportedAction = !["dst-nat", "redirect", "netmap", "same"].includes(action);
    const allPorts = portSpecCoversAllPorts(portSpec);
    const ruleConflict =
      unsupportedAction ||
      portSpec.kind === "ambiguous" ||
      allPorts;

    if (!disabled) {
      activeSpecificRules.push({
        index,
        rule,
        wanMatch,
        protoSpec,
        portSpec,
        unsupportedAction,
      });
    }

    const toIp = parseIpAddress(rule["to-addresses"]);
    const internalIp = toIp?.family === 4 ? toIp.normalized : null;
    const toPortsRaw = rule["to-ports"] !== undefined ? Number(rule["to-ports"]) : null;
    const internalPort =
      Number.isInteger(toPortsRaw) && toPortsRaw >= 1 && toPortsRaw <= 65535
        ? toPortsRaw
        : null;

    const shouldReportInPortForwards =
      wanMatch.matches ||
      (normalizedRuleWan !== null && normalizedRuleWan !== wanSpec?.comparable);

    if (shouldReportInPortForwards) {
      if (allPorts) {
        portForwards.push({
          id: rule[".id"] ?? null,
          enabled: !disabled,
          wan: normalizedRuleWan,
          protocol: protoForReport,
          allPorts: true,
          internalIp,
          internalPort,
          conflict: ruleConflict,
          managed: tag?.kind === "pf",
        });
      } else {
        for (const item of portSpec.items) {
          portForwards.push({
            id: rule[".id"] ?? null,
            enabled: !disabled,
            wan: normalizedRuleWan,
            protocol: protoForReport,
            ...(item.port !== undefined
              ? { externalPort: item.port }
              : { externalPortStart: item.start, externalPortEnd: item.end }),
            internalIp,
            internalPort,
            conflict: ruleConflict,
            managed: tag?.kind === "pf",
          });
        }
      }
    }
  }

  return {
    portForwards,
    blanketDmzs,
    mgmtExcludeRules,
    activeSpecificRules,
    activeAcceptRules,
  };
}

function hasPortForwardConflict(portForwards, { protocol, externalPort, wanComparable }) {
  return portForwards.some((rule) => {
    if (rule.enabled === false) return false;
    const sameWan = !rule.wan || !wanComparable || rule.wan === wanComparable;
    if (!sameWan) return false;
    const protoSpec = parseProtocolSpec(rule.protocol);
    if (!protoSpecsOverlap(protoSpec, protocol)) return false;
    if (rule.allPorts === true || rule.conflict === true) return true;
    if (rule.externalPort === externalPort) return true;
    if (
      Number.isInteger(rule.externalPortStart) &&
      Number.isInteger(rule.externalPortEnd) &&
      externalPort >= rule.externalPortStart &&
      externalPort <= rule.externalPortEnd
    ) {
      return true;
    }
    return false;
  });
}

// No RouterOS 7.x a REST devolve endereço e porta em campos separados
// (`src-address` + `src-port`, ..., `reply-dst-address` + `reply-dst-port`). Uma
// chave só com endereços tratava como "a mesma conexão" qualquer conexão nova entre
// os mesmos IPs (a própria leitura do painel, um Winbox reconectado, um broadcast
// UDP recorrente) e impedia a confirmação. A porta ausente (ICMP e afins) vira "".
function readConntrackPort(value) {
  if (value === undefined || value === null) return "";
  const text = typeof value === "number" ? String(value) : typeof value === "string" ? value.trim() : null;
  if (text === null) return null;
  if (text === "") return "";
  if (!/^\d{1,5}$/.test(text) || Number(text) > 65535) return null;
  return String(Number(text));
}

function readConntrackText(value) {
  return typeof value === "string" ? value.trim() : "";
}

// Devolve `null` quando a entrada não tem `.id`, protocolo, origem ou destino, ou quando
// algum campo de porta presente não é um número de porta válido.
function parseConnectionEntry(entry) {
  if (!isPlainObject(entry)) return null;
  const id = readConntrackText(entry[".id"]);
  const protocol = readConntrackText(entry.protocol).toLowerCase();
  const src = readConntrackText(entry["src-address"]);
  const dst = readConntrackText(entry["dst-address"]);
  if (!id || !protocol || !src || !dst) return null;
  const rSrc = readConntrackText(entry["reply-src-address"]);
  const rDst = readConntrackText(entry["reply-dst-address"]);
  const srcPort = readConntrackPort(entry["src-port"]);
  const dstPort = readConntrackPort(entry["dst-port"]);
  const rSrcPort = readConntrackPort(entry["reply-src-port"]);
  const rDstPort = readConntrackPort(entry["reply-dst-port"]);
  if ([srcPort, dstPort, rSrcPort, rDstPort].includes(null)) return null;
  return {
    id,
    protocol,
    dstAddress: dst,
    dstPort,
    tupleKey: [protocol, src, srcPort, dst, dstPort, rSrc, rSrcPort, rDst, rDstPort].join("|"),
    counters: readConntrackCounters(entry),
    timeoutMs: parseRouterOsDurationMs(entry.timeout),
    offloaded: asBool(entry.fasttrack) || asBool(entry["hw-offload"]),
  };
}

// Duração do RouterOS ("23h59m46s", "5s", "1w2d", "4s500ms" ou "hh:mm:ss") em milissegundos.
// Formato desconhecido devolve `undefined` e a duração não entra na comparação.
function parseRouterOsDurationMs(value) {
  if (typeof value !== "string") return undefined;
  const text = value.trim();
  if (!text) return undefined;
  const clock = /^(\d+):([0-5]\d):([0-5]\d)$/.exec(text);
  if (clock) {
    return ((Number(clock[1]) * 60 + Number(clock[2])) * 60 + Number(clock[3])) * 1000;
  }
  if (!/^(\d+(ms|w|d|h|m|s))+$/.test(text)) return undefined;
  const unitMs = { w: 604800000, d: 86400000, h: 3600000, m: 60000, s: 1000, ms: 1 };
  let total = 0;
  for (const [, amount, unit] of text.matchAll(/(\d+)(ms|w|d|h|m|s)/g)) {
    total += Number(amount) * unitMs[unit];
  }
  return Number.isSafeInteger(total) ? total : undefined;
}

// Contadores de tráfego da entrada (pacotes e bytes nos dois sentidos, inclusive os do
// fasttrack). Só crescem enquanto a entrada existe; campo ausente ou ilegível simplesmente
// não entra na comparação.
const CONNTRACK_COUNTER_FIELDS = [
  "orig-packets",
  "repl-packets",
  "orig-bytes",
  "repl-bytes",
  "orig-fasttrack-packets",
  "repl-fasttrack-packets",
  "orig-fasttrack-bytes",
  "repl-fasttrack-bytes",
];

function readConntrackCounters(entry) {
  const counters = {};
  for (const field of CONNTRACK_COUNTER_FIELDS) {
    const raw = entry[field];
    const text =
      typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0
        ? String(raw)
        : typeof raw === "string"
          ? raw.trim()
          : "";
    if (/^[0-9]{1,20}$/.test(text)) counters[field] = BigInt(text);
  }
  return counters;
}

// "Mesma entrada" do snapshot: mesmo `.id`, mesma tupla completa e nenhuma prova de que a
// entrada foi recriada. No RouterOS 7.24.7 uma conexão apagada que volta logo em seguida
// (broadcast UDP, keepalive SIP, sessão TCP de LAN que continua trafegando) pode ser recriada
// reaproveitando o mesmo `.id`. Duas provas de recriação:
//   1. algum contador menor que o do snapshot (contadores nunca diminuem numa entrada viva);
//   2. todos os contadores iguais e o tempo restante (`timeout`) MAIOR que o do snapshot. O
//      timeout de uma entrada viva só é renovado quando passa pacote por ela, e pacote
//      aumenta os contadores; sem pacote ele só diminui. Fluxos de 1 pacote (o keepalive SIP
//      visto na bancada: 1/0 pacotes) voltam com contadores idênticos e só este sinal os separa.
//      Não vale para entradas com fasttrack/hw-offload, cujo tráfego pode não passar pelos
//      contadores lidos aqui.
// Sem prova (contadores maiores, ausentes ou ilegíveis; timeout ilegível) a entrada continua
// sendo tratada como a mesma: o erro possível é um falso "ainda presente" (operação
// inconclusiva), nunca uma confirmação de limpeza que não aconteceu.
function isSameConnectionEntry(snap, current) {
  if (!current || current.tupleKey !== snap.tupleKey) return false;
  for (const [field, before] of Object.entries(snap.counters ?? {})) {
    const after = current.counters?.[field];
    if (after !== undefined && after < before) return false;
  }
  return !isRecreatedByTimeout(snap, current);
}

function isRecreatedByTimeout(snap, current) {
  if (snap.offloaded || current.offloaded) return false;
  if (!Number.isSafeInteger(snap.timeoutMs) || !Number.isSafeInteger(current.timeoutMs)) {
    return false;
  }
  if (current.timeoutMs <= snap.timeoutMs) return false;
  const fields = Object.keys(snap.counters ?? {});
  if (fields.length === 0) return false;
  return fields.every((field) => current.counters?.[field] === snap.counters[field]);
}

// Conexão do próprio painel (ou de outro cliente) com o serviço de gerência do roteador:
// TCP com destino `managementHost:managementPort`. Fica fora do snapshot.
function isManagementConnection(parsed, management) {
  if (!management.host || management.port === null) return false;
  if (parsed.protocol !== "tcp") return false;
  if (parsed.dstPort !== String(management.port)) return false;
  return parseIpAddress(parsed.dstAddress)?.normalized === management.host;
}

function resolveManagementPort(rawPort) {
  const port = Number(rawPort);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function sleepWithSignal(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      return reject(makeOpError("TIMEOUT", "Tempo limite esgotado na verificação."));
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(makeOpError("TIMEOUT", "Tempo limite esgotado na verificação."));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export function createMikrotikOperations({
  request,
  observeTopology,
  signal: factorySignal,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  managementHost = null,
  managementPort = null,
  verifyPollIntervalMs = DEFAULT_VERIFY_POLL_MS,
  verifyMaxWaitMs = null,
  conntrackVerifyPollMs = DEFAULT_CONNTRACK_VERIFY_POLL_MS,
  conntrackVerifyMaxWaitMs = MAX_CONNTRACK_VERIFY_WAIT_MS,
} = {}) {
  if (typeof request !== "function") {
    throw new Error("createMikrotikOperations requer uma função request(method, path, options).");
  }

  const effectiveTimeoutMs =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const pollMs =
    Number.isFinite(verifyPollIntervalMs) && verifyPollIntervalMs > 0
      ? verifyPollIntervalMs
      : DEFAULT_VERIFY_POLL_MS;
  const conntrackPollMs =
    Number.isFinite(conntrackVerifyPollMs) && conntrackVerifyPollMs > 0
      ? conntrackVerifyPollMs
      : DEFAULT_CONNTRACK_VERIFY_POLL_MS;
  // O verify inteiro (leituras + esperas) roda dentro do mesmo limite de tempo de cada chamada.
  const conntrackWaitMs = Math.min(
    Number.isFinite(conntrackVerifyMaxWaitMs) && conntrackVerifyMaxWaitMs >= 0
      ? conntrackVerifyMaxWaitMs
      : MAX_CONNTRACK_VERIFY_WAIT_MS,
    Math.floor(effectiveTimeoutMs * 0.6),
  );
  const optionsMgmt = { managementHost, managementPort };
  const conntrackManagement = {
    host: resolveManagementHost(managementHost),
    port: resolveManagementPort(managementPort),
  };

  let writeStarted = false;
  let conntrackSnapshot = null;
  let conntrackExecuted = false;
  let lastConntrackClearedCount = 0;
  let lastNatPlan = null;

  async function withSignal(callSignal, fn) {
    if (factorySignal?.aborted || callSignal?.aborted) {
      throw makeOpError("TIMEOUT", "Operação cancelada por tempo limite.", {
        preSend: !writeStarted,
      });
    }
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    factorySignal?.addEventListener("abort", onAbort, { once: true });
    callSignal?.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), effectiveTimeoutMs);
    timer.unref?.();

    let onControllerAbort;
    const abortPromise = new Promise((_, reject) => {
      onControllerAbort = () => {
        reject(
          makeOpError("TIMEOUT", "Operação cancelada por tempo limite.", {
            preSend: !writeStarted,
          }),
        );
      };
      controller.signal.addEventListener("abort", onControllerAbort, { once: true });
    });

    const workPromise = Promise.resolve().then(() => fn(controller.signal));
    // Prevent unhandled rejection if abortPromise wins first and workPromise later rejects.
    workPromise.catch(() => {});

    try {
      return await Promise.race([workPromise, abortPromise]);
    } finally {
      clearTimeout(timer);
      factorySignal?.removeEventListener("abort", onAbort);
      callSignal?.removeEventListener("abort", onAbort);
      if (onControllerAbort) {
        controller.signal.removeEventListener("abort", onControllerAbort);
      }
    }
  }

  async function safeRequest(method, path, { body, signal } = {}) {
    const isMutating = ["PUT", "POST", "PATCH", "DELETE"].includes(method.toUpperCase());
    if (isMutating) {
      writeStarted = true;
    }
    try {
      return await request(method, path, { body, signal });
    } catch (error) {
      throw sanitizeRemoteError(error, { allowPreSend: !writeStarted });
    }
  }

  async function probeTopologyAndValidate(req, signal) {
    if (typeof observeTopology !== "function") {
      throw makeOpError("TOPOLOGY_MISMATCH", "Observação de topologia indisponível.", {
        preSend: !writeStarted,
      });
    }
    let observed;
    try {
      observed = await observeTopology({ signal });
    } catch (error) {
      throw sanitizeRemoteError(error, {
        allowPreSend: !writeStarted,
        fallbackCode: "TOPOLOGY_MISMATCH",
      });
    }
    if (!isPlainObject(observed) || observed.incomplete === true || observed.complete === false) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Topologia observada incompleta.", {
        preSend: !writeStarted,
      });
    }
    const observedLans = normalizeIpv4LanList(observed.lanNetworks);
    const observedWans = normalizeWanTargetList(observed.wanTargets);
    if (!observedLans || observedLans.length === 0 || !observedWans || observedWans.length === 0) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Redes LAN ou alvos WAN não observados.", {
        preSend: !writeStarted,
      });
    }

    if (Array.isArray(req?.lanNetworks)) {
      const reqLans = normalizeIpv4LanList(req.lanNetworks);
      if (!reqLans || !reqLans.every((cidr) => observedLans.includes(cidr))) {
        throw makeOpError("TOPOLOGY_MISMATCH", "Redes LAN cadastradas divergem da topologia.", {
          preSend: !writeStarted,
        });
      }
    }
    if (Array.isArray(req?.wanTargets)) {
      const reqWans = normalizeWanTargetList(req.wanTargets);
      if (!reqWans || !reqWans.every((w) => observedWans.includes(w))) {
        throw makeOpError("TOPOLOGY_MISMATCH", "Alvos WAN cadastrados divergem da topologia.", {
          preSend: !writeStarted,
        });
      }
    }

    const rawWan = req?.wan ?? req?.parameters?.wan ?? null;
    if (!rawWan) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Alvo WAN ausente.", { preSend: !writeStarted });
    }
    const wanSpec = classifyWanTarget(rawWan, { preSend: !writeStarted });
    if (!observedWans.includes(wanSpec.comparable)) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Alvo WAN não observado no equipamento.", {
        preSend: !writeStarted,
      });
    }

    const internalIpRaw = req?.parameters?.internalIp;
    const parsedIp = parseIpAddress(internalIpRaw);
    if (!parsedIp || parsedIp.family !== 4 || isForbiddenTargetIp(parsedIp)) {
      throw makeOpError("TOPOLOGY_MISMATCH", "IP interno deve ser um IPv4 válido.", {
        preSend: !writeStarted,
      });
    }
    if (!ipInAnyCidr(parsedIp, observedLans)) {
      throw makeOpError("TOPOLOGY_MISMATCH", "IP interno fora das redes LAN observadas.", {
        preSend: !writeStarted,
      });
    }

    return {
      observed,
      observedLans,
      observedWans,
      wanSpec,
      internalIp: parsedIp.normalized,
    };
  }

  async function inspectNatState(req, signal) {
    const topo = await probeTopologyAndValidate(req, signal);
    const [natRaw, filterRaw] = await Promise.all([
      safeRequest("GET", "/ip/firewall/nat", { signal }),
      safeRequest("GET", "/ip/firewall/filter", { signal }),
    ]);
    const natRules = assertTableArray(natRaw, "nat", { preSend: !writeStarted });
    const filterRules = assertTableArray(filterRaw, "filter", { preSend: !writeStarted });

    const dstnat = analyzeDstnat(natRules, {
      wanSpec: topo.wanSpec,
      observedTopology: topo.observed,
    });
    if (dstnat.invalidRule) {
      throw makeOpError(
        "PRECONDITION_FAILED",
        "Existe regra NAT inválida ativa; corrigir antes de operar.",
        { preSend: !writeStarted },
      );
    }
    if (dstnat.jumpConflict) {
      throw makeOpError(
        req.type === "dmz" ? "DMZ_CONFLICT" : "RULE_CONFLICT",
        "Regra jump na cadeia dstnat impede comprovar segurança.",
        { preSend: !writeStarted },
      );
    }

    const mgmt = buildManagementContext({
      optionsMgmt,
      observedTopology: topo.observed,
      filterRules,
      wanSpec: topo.wanSpec,
    });

    const matchingDmzs = dstnat.blanketDmzs.filter((d) => d.matchesTargetWan);
    const multipleDmzs = matchingDmzs.length > 1;
    const primaryDmz = matchingDmzs[0] ?? null;

    let dmzPrecedence = "specific_first";
    let portForwardPrecedenceVerified = true;
    if (primaryDmz) {
      const specificAfterDmz = dstnat.activeSpecificRules.some(
        (s) => s.wanMatch.matches && s.index > primaryDmz.index,
      );
      if (specificAfterDmz || multipleDmzs || primaryDmz.invalidBlanket) {
        dmzPrecedence = "dmz_first";
        portForwardPrecedenceVerified = false;
      }
    }

    const filterCheck = isForwardFilterSafe(filterRules, {
      wanSpec: topo.wanSpec,
      observedTopology: topo.observed,
      internalIp: topo.internalIp,
      protocol: req.type === "port_forward" ? req.parameters.protocol : null,
      internalPort: req.type === "port_forward" ? req.parameters.internalPort : null,
    });
    if (!filterCheck.safe) {
      throw makeOpError("PRECONDITION_FAILED", filterCheck.reason, { preSend: !writeStarted });
    }

    if (req.type === "port_forward") {
      const { protocol, externalPort } = req.parameters;
      if (
        protocol === "tcp" &&
        ((mgmt.mgmtOnWan && mgmt.mgmtPort === externalPort) ||
          mgmt.requiredExcludePorts.has(externalPort) ||
          dstnat.mgmtExcludeRules.some(
            (ex) =>
              ex.wanMatch.matches &&
              portSpecCoversPort(ex.portSpec, externalPort),
          ))
      ) {
        throw makeOpError(
          "RULE_CONFLICT",
          "Porta solicitada conflita com o acesso de gerenciamento do equipamento.",
          { preSend: !writeStarted },
        );
      }

      if (dmzPrecedence === "dmz_first") {
        throw makeOpError(
          "RULE_CONFLICT",
          "Precedência entre regras específicas e DMZ está invertida ou ambígua.",
          { preSend: !writeStarted },
        );
      }

      const dmzOut = primaryDmz
        ? {
            enabled: true,
            internalIp: primaryDmz.internalIp,
            wan: primaryDmz.wan ?? topo.wanSpec.comparable,
            conflict: Boolean(multipleDmzs || primaryDmz.invalidBlanket),
            blocksPortForwards: Boolean(multipleDmzs || primaryDmz.invalidBlanket),
          }
        : { enabled: false, internalIp: null, wan: topo.wanSpec.comparable };

      return {
        plan: {
          type: "port_forward",
          reqSignature: `${topo.wanSpec.comparable}|${protocol}|${externalPort}|${topo.internalIp}|${req.parameters.internalPort}`,
          topo,
          dstnat,
          mgmt,
          primaryDmz,
          dmzOut,
          dmzPrecedence,
          portForwardPrecedenceVerified,
          hasConflict:
            dmzOut.blocksPortForwards ||
            hasPortForwardConflict(dstnat.portForwards, {
              protocol,
              externalPort,
              wanComparable: topo.wanSpec.comparable,
            }),
        },
        state: {
          lanNetworks: topo.observedLans,
          wanTargets: topo.observedWans,
          portForwards: dstnat.portForwards,
          dmz: dmzOut,
          dmzPrecedence,
          portForwardPrecedenceVerified,
        },
      };
    }

    // type === "dmz"
    if (
      mgmt.managementUnsafeFlag ||
      mgmt.unboundedWanInput ||
      (mgmt.mgmtOnWan && mgmt.requiredExcludePorts.size === 0)
    ) {
      throw makeOpError(
        "TOPOLOGY_MISMATCH",
        "DMZ blanket bloqueada: acesso de gerenciamento na WAN não pode ser isolado com segurança.",
        { preSend: !writeStarted },
      );
    }

    const acceptAfterDmz =
      primaryDmz &&
      dstnat.activeAcceptRules.some(
        (a) => a.wanMatch.matches && a.index > primaryDmz.index,
      );

    const broadRuleBlockingDmz =
      dstnat.activeSpecificRules.some((s) => s.wanMatch.matches && isBroadDstnatRule(s)) ||
      dstnat.activeAcceptRules.some((a) => a.wanMatch.matches && isBroadDstnatRule(a));

    const mgmtExcludeConflict = [...mgmt.requiredExcludePorts].some((port) => {
      const cutIdx = primaryDmz ? primaryDmz.index : Infinity;
      const hasValidPreExisting = dstnat.mgmtExcludeRules.some((ex) =>
        isValidMgmtExcludeRule(ex, {
          wanSpec: topo.wanSpec,
          port,
          maxIndex: cutIdx,
          activeSpecificRules: dstnat.activeSpecificRules,
          blanketDmzs: dstnat.blanketDmzs,
        }),
      );
      if (hasValidPreExisting) return false;
      return dstnat.activeSpecificRules.some(
        (s) =>
          s.index < cutIdx &&
          s.wanMatch.matches &&
          s.protoSpec.matchesTcp &&
          portSpecCoversPort(s.portSpec, port),
      );
    });

    const useNegativeMgmtDst = computeUseNegativeMgmtDst(topo.wanSpec, mgmt);
    const existingDmzWanMismatch = Boolean(
      primaryDmz &&
        !ruleMatchesExactWanScope(primaryDmz.rule, topo.wanSpec, {
          negatedHost: useNegativeMgmtDst ? mgmt.mgmtHost : null,
        }),
    );

    const dmzConflict = Boolean(
      multipleDmzs ||
        acceptAfterDmz ||
        dmzPrecedence === "dmz_first" ||
        broadRuleBlockingDmz ||
        mgmtExcludeConflict ||
        existingDmzWanMismatch ||
        (primaryDmz &&
          (primaryDmz.invalidBlanket ||
            !primaryDmz.managed ||
            primaryDmz.internalIp !== topo.internalIp)),
    );

    const dmzOut = primaryDmz
      ? {
          enabled: true,
          internalIp: primaryDmz.internalIp,
          wan: primaryDmz.wan ?? topo.wanSpec.comparable,
          conflict: dmzConflict,
        }
      : {
          enabled: false,
          internalIp: null,
          wan: topo.wanSpec.comparable,
          ...(dmzConflict ? { conflict: true } : {}),
        };

    return {
      plan: {
        type: "dmz",
        reqSignature: `${topo.wanSpec.comparable}|${topo.internalIp}`,
        topo,
        dstnat,
        mgmt,
        primaryDmz,
        dmzOut,
        dmzConflict,
        dmzPrecedence,
      },
      state: {
        lanNetworks: topo.observedLans,
        wanTargets: topo.observedWans,
        portForwards: dstnat.portForwards,
        dmz: dmzOut,
        dmzPrecedence,
        portForwardPrecedenceVerified,
      },
    };
  }

  async function fetchNatRules(signal) {
    const natRaw = await safeRequest("GET", "/ip/firewall/nat", { signal });
    return assertTableArray(natRaw, "nat", { preSend: !writeStarted });
  }

  function requireSingleExactRule({ tagged, exact }, what) {
    if (tagged.length === 0 || exact.length === 0) {
      throw makeOpError(
        "RULE_NOT_FOUND",
        `Regra do painel não encontrada ou alterada fora do painel (${what}).`,
        { preSend: !writeStarted },
      );
    }
    if (tagged.length > 1 || exact.length > 1) {
      throw makeOpError(
        "PRECONDITION_FAILED",
        `Há mais de uma regra idêntica do painel (${what}); resolva no equipamento.`,
        { preSend: !writeStarted },
      );
    }
    return exact[0];
  }

  // Leitura para desfazer: confirma que a regra exata do painel ainda existe e guarda
  // um retrato do que será removido. Não consulta o filtro: remover não abre acesso.
  async function inspectRemoval(req, signal) {
    const topo = await probeTopologyAndValidate(req, signal);
    const natRules = await fetchNatRules(signal);
    const mgmtHost = resolveManagementHost(
      optionsMgmt.managementHost ?? topo.observed?.managementHost,
    );

    if (req.type === "port_forward_remove") {
      const params = { ...req.parameters, internalIp: topo.internalIp };
      const found = findManagedPortForward(natRules, topo.wanSpec, params);
      const rule = requireSingleExactRule(found, "O redirecionamento");
      lastNatPlan = {
        type: "port_forward_remove",
        reqSignature: `${topo.wanSpec.comparable}|${params.protocol}|${params.externalPort}|${topo.internalIp}|${params.internalPort}`,
        topo,
      };
      return {
        lanNetworks: topo.observedLans,
        wanTargets: topo.observedWans,
        removal: {
          snapshot: {
            wan: topo.wanSpec.comparable,
            protocol: params.protocol,
            externalPort: params.externalPort,
            internalIp: topo.internalIp,
            internalPort: params.internalPort,
            comment: found.tag,
            ruleId: rule[".id"] ?? null,
          },
        },
      };
    }

    // type === "dmz_remove"
    const found = findManagedDmz(natRules, topo.wanSpec, topo.internalIp, mgmtHost);
    const rule = requireSingleExactRule(found, "A DMZ");
    if (findOtherActiveDmz(natRules, topo.wanSpec, topo.observed, rule).length > 0) {
      throw makeOpError(
        "DMZ_CONFLICT",
        "Existe outra DMZ ativa nesta WAN; o painel não remove a exceção da porta de gerência enquanto houver DMZ.",
        { preSend: !writeStarted },
      );
    }
    const exceptions = natRules
      .filter((r) => isExactManagedMgmtExclude(r, topo.wanSpec))
      .map((r) => {
        const exTag = parseManagedTag(r.comment);
        return { port: exTag.port, comment: r.comment, ruleId: r[".id"] ?? null };
      });
    lastNatPlan = {
      type: "dmz_remove",
      reqSignature: `${topo.wanSpec.comparable}|${topo.internalIp}`,
      topo,
    };
    return {
      lanNetworks: topo.observedLans,
      wanTargets: topo.observedWans,
      removal: {
        snapshot: {
          wan: topo.wanSpec.comparable,
          internalIp: topo.internalIp,
          comment: found.tag,
          ruleId: rule[".id"] ?? null,
          managementExceptions: exceptions,
        },
      },
    };
  }

  async function listManagedRules(req, options = {}) {
    const registeredWans = normalizeWanTargetList(req?.wanTargets);
    if (!registeredWans || registeredWans.length === 0) {
      throw makeOpError("TOPOLOGY_MISMATCH", "Alvos WAN cadastrados ausentes.", {
        preSend: true,
      });
    }
    return withSignal(options.signal, async (signal) => {
      const natRules = await fetchNatRules(signal);
      return collectManagedRules(natRules, {
        wanTargets: registeredWans,
        mgmtHost: resolveManagementHost(optionsMgmt.managementHost),
      });
    });
  }

  async function readState(req, options = {}) {
    if (!req || typeof req !== "object") {
      throw makeOpError("PRECONDITION_FAILED", "Requisição readState inválida.", {
        preSend: !writeStarted,
      });
    }
    return withSignal(options.signal, async (signal) => {
      if (req.type === "conntrack_clear") {
        const rawConns = await safeRequest("GET", "/ip/firewall/connection", { signal });
        const entries = assertTableArray(rawConns, "connection", { preSend: !writeStarted });
        const snapshot = [];
        let managementEntries = 0;
        for (const entry of entries) {
          const parsed = parseConnectionEntry(entry);
          if (!parsed) {
            throw makeOpError(
              "PRECONDITION_FAILED",
              "Entrada conntrack sem id ou tupla válida.",
              { preSend: !writeStarted },
            );
          }
          // Apagar a própria sessão do painel com a gerência não limpa nada útil e
          // faria o verify() "ver" a conexão que o próprio painel reabre a cada leitura.
          if (isManagementConnection(parsed, conntrackManagement)) {
            managementEntries += 1;
            continue;
          }
          snapshot.push({
            id: parsed.id,
            tupleKey: parsed.tupleKey,
            counters: parsed.counters,
            timeoutMs: parsed.timeoutMs,
            offloaded: parsed.offloaded,
          });
        }
        conntrackSnapshot = snapshot;
        conntrackExecuted = false;
        return {
          conntrackEntries: snapshot.length,
          conntrackManagementEntries: managementEntries,
          lanNetworks: Array.isArray(req.lanNetworks) ? req.lanNetworks : [],
          wanTargets: Array.isArray(req.wanTargets) ? req.wanTargets : [],
          portForwards: [],
          dmz: { enabled: false, internalIp: null, wan: null },
        };
      }

      if (req.type === "port_forward" || req.type === "dmz") {
        const inspected = await inspectNatState(req, signal);
        lastNatPlan = inspected.plan;
        return inspected.state;
      }

      if (req.type === "port_forward_remove" || req.type === "dmz_remove") {
        return inspectRemoval(req, signal);
      }

      throw makeOpError("PRECONDITION_FAILED", "Tipo de operação não suportado.", {
        preSend: !writeStarted,
      });
    });
  }

  // DELETE de uma regra NAT pelo `.id` recém-lido. 404 significa que ela já saiu
  // (o verify decide se o estado final é o esperado); qualquer outro erro, depois
  // de iniciada a escrita, deixa o resultado inconclusivo.
  async function deleteNatRule(id, signal) {
    writeStarted = true;
    try {
      await request("DELETE", `/ip/firewall/nat/${encodeURIComponent(id)}`, { signal });
      return true;
    } catch (error) {
      const status = Number(error?.status ?? error?.statusCode ?? error?.httpStatus);
      if (status === 404) return false;
      throw sanitizeRemoteError(error, { allowPreSend: false });
    }
  }

  function requireRemovalPlan(type, signature) {
    if (!lastNatPlan || lastNatPlan.type !== type || lastNatPlan.reqSignature !== signature) {
      throw makeOpError("PRECONDITION_FAILED", "Estado NAT não lido previamente para estes parâmetros.", {
        preSend: !writeStarted,
      });
    }
    return lastNatPlan;
  }

  function ruleIdOrThrow(rule) {
    const id = typeof rule?.[".id"] === "string" ? rule[".id"].trim() : "";
    if (!id) {
      throw makeOpError("PRECONDITION_FAILED", "Regra do painel sem identificador no equipamento.", {
        preSend: !writeStarted,
      });
    }
    return id;
  }

  async function executePortForwardRemove(req, signal) {
    const reqWan = normalizeWanComparable(req?.wan ?? req?.parameters?.wan ?? "");
    const { protocol, externalPort, internalIp, internalPort } = req.parameters ?? {};
    const plan = requireRemovalPlan(
      "port_forward_remove",
      `${reqWan}|${protocol}|${externalPort}|${internalIp}|${internalPort}`,
    );

    // O `.id` do RouterOS pode mudar (reinício, renumeração): a regra é localizada de
    // novo, pelo comentário e pelos campos, imediatamente antes do DELETE.
    const natRules = await fetchNatRules(signal);
    const found = findManagedPortForward(natRules, plan.topo.wanSpec, {
      protocol,
      externalPort,
      internalIp,
      internalPort,
    });
    const rule = requireSingleExactRule(found, "O redirecionamento");
    const ruleId = ruleIdOrThrow(rule);
    if (signal.aborted) {
      throw makeOpError("TIMEOUT", "Tempo limite esgotado antes de remover a regra.", {
        preSend: !writeStarted,
      });
    }
    const deleted = await deleteNatRule(ruleId, signal);
    return { applied: true, removed: deleted, ruleId, tag: found.tag };
  }

  async function executeDmzRemove(req, signal) {
    const reqWan = normalizeWanComparable(req?.wan ?? req?.parameters?.wan ?? "");
    const { internalIp } = req.parameters ?? {};
    const plan = requireRemovalPlan("dmz_remove", `${reqWan}|${internalIp}`);
    const { wanSpec, observed } = plan.topo;
    const mgmtHost = resolveManagementHost(optionsMgmt.managementHost ?? observed?.managementHost);

    // 1) A DMZ sai primeiro. Se o processo parar aqui, sobram só exceções de gerência
    //    (inofensivas). A ordem inversa deixaria a DMZ ativa sem a exceção.
    const natRules = await fetchNatRules(signal);
    const found = findManagedDmz(natRules, wanSpec, internalIp, mgmtHost);
    const dmzRule = requireSingleExactRule(found, "A DMZ");
    if (findOtherActiveDmz(natRules, wanSpec, observed, dmzRule).length > 0) {
      throw makeOpError(
        "DMZ_CONFLICT",
        "Existe outra DMZ ativa nesta WAN; o painel não remove a DMZ e a exceção da porta de gerência.",
        { preSend: !writeStarted },
      );
    }
    const dmzId = ruleIdOrThrow(dmzRule);
    if (signal.aborted) {
      throw makeOpError("TIMEOUT", "Tempo limite esgotado antes de remover a DMZ.", {
        preSend: !writeStarted,
      });
    }
    await deleteNatRule(dmzId, signal);

    // 2) Só depois saem as exceções da porta de gerência criadas pelo painel nesta WAN.
    //    Cada exceção é relocalizada por leitura nova imediatamente antes do seu DELETE.
    const removedExceptionIds = [];
    let exceptionsKept = false;
    for (let attempt = 0; ; attempt += 1) {
      if (attempt >= 16) {
        throw makeOpError(
          "PRECONDITION_FAILED",
          "Exceções de gerência da DMZ não estabilizaram após as remoções.",
          { preSend: false },
        );
      }
      if (signal.aborted) {
        throw makeOpError("TIMEOUT", "Tempo limite esgotado ao remover as exceções da DMZ.", {
          preSend: false,
        });
      }
      const current = await fetchNatRules(signal);
      if (findOtherActiveDmz(current, wanSpec, observed, null).length > 0) {
        // Apareceu outra DMZ na WAN: a exceção continua protegendo a gerência.
        exceptionsKept = true;
        break;
      }
      const exception = current.find((r) => isExactManagedMgmtExclude(r, wanSpec));
      if (!exception) break;
      const exceptionId = ruleIdOrThrow(exception);
      await deleteNatRule(exceptionId, signal);
      removedExceptionIds.push(exceptionId);
    }
    return {
      applied: true,
      ruleId: dmzId,
      removedExceptionIds,
      exceptionsKept,
      tag: found.tag,
    };
  }

  async function executeConntrackClear(signal) {
    if (!Array.isArray(conntrackSnapshot)) {
      throw makeOpError(
        "PRECONDITION_FAILED",
        "Snapshot conntrack não foi capturado em readState.",
        { preSend: !writeStarted },
      );
    }
    conntrackExecuted = true;
    lastConntrackClearedCount = 0;
    if (conntrackSnapshot.length === 0) {
      return { clearedCount: 0 };
    }

    const currentRaw = await safeRequest("GET", "/ip/firewall/connection", { signal });
    const currentEntries = assertTableArray(currentRaw, "connection", { preSend: !writeStarted });
    const currentById = new Map();
    for (const entry of currentEntries) {
      const parsed = parseConnectionEntry(entry);
      if (parsed) currentById.set(parsed.id, parsed);
    }

    let clearedCount = 0;
    for (const snap of conntrackSnapshot) {
      if (signal.aborted) {
        throw makeOpError("TIMEOUT", "Tempo limite esgotado antes de concluir conntrack.", {
          preSend: !writeStarted,
        });
      }
      if (!isSameConnectionEntry(snap, currentById.get(snap.id))) {
        // ID expired, recycled for a different tuple or reused by a connection created
        // after the snapshot (counters went backwards) -> never delete!
        continue;
      }
      writeStarted = true;
      try {
        await request("DELETE", `/ip/firewall/connection/${encodeURIComponent(snap.id)}`, {
          signal,
        });
        clearedCount += 1;
      } catch (error) {
        const status = Number(error?.status ?? error?.statusCode ?? error?.httpStatus);
        if (status === 404) {
          // Expired just before DELETE; verify() confirms by tuple whether gone.
          continue;
        }
        throw sanitizeRemoteError(error, { allowPreSend: false });
      }
    }
    lastConntrackClearedCount = clearedCount;
    return { clearedCount };
  }

  async function executePortForward(req, signal) {
    const reqWan = normalizeWanComparable(req?.wan ?? req?.parameters?.wan ?? "");
    const { protocol, externalPort, internalIp, internalPort } = req.parameters ?? {};
    const expectedSig = `${reqWan}|${protocol}|${externalPort}|${internalIp}|${internalPort}`;
    if (
      !lastNatPlan ||
      lastNatPlan.type !== "port_forward" ||
      lastNatPlan.reqSignature !== expectedSig
    ) {
      throw makeOpError("PRECONDITION_FAILED", "Estado NAT não lido previamente para estes parâmetros.", {
        preSend: !writeStarted,
      });
    }
    if (lastNatPlan.hasConflict) {
      throw makeOpError("RULE_CONFLICT", "Conflito de regra detectado antes do envio.", {
        preSend: !writeStarted,
      });
    }

    const wanSpec = lastNatPlan.topo.wanSpec;
    const tag = buildPortForwardTag({
      wan: wanSpec.comparable,
      protocol,
      externalPort,
      internalIp,
      internalPort,
    });

    const body = {
      chain: "dstnat",
      action: "dst-nat",
      protocol,
      ...(wanSpec.kind === "ip"
        ? { "dst-address": wanSpec.routerAddress }
        : { "in-interface": wanSpec.interfaceName }),
      "dst-port": String(externalPort),
      "to-addresses": internalIp,
      "to-ports": String(internalPort),
      comment: tag,
      ...(lastNatPlan.primaryDmz?.rule?.[".id"]
        ? { "place-before": lastNatPlan.primaryDmz.rule[".id"] }
        : {}),
    };

    const created = await safeRequest("PUT", "/ip/firewall/nat", { body, signal });
    const ruleId =
      typeof created?.[".id"] === "string"
        ? created[".id"]
        : typeof created?.ret === "string"
          ? created.ret
          : null;
    return { applied: true, ruleId, tag };
  }

  async function executeDmz(req, signal) {
    const reqWan = normalizeWanComparable(req?.wan ?? req?.parameters?.wan ?? "");
    const { internalIp } = req.parameters ?? {};
    const expectedSig = `${reqWan}|${internalIp}`;
    if (
      !lastNatPlan ||
      lastNatPlan.type !== "dmz" ||
      lastNatPlan.reqSignature !== expectedSig
    ) {
      throw makeOpError("PRECONDITION_FAILED", "Estado NAT não lido previamente para estes parâmetros.", {
        preSend: !writeStarted,
      });
    }
    if (lastNatPlan.dmzConflict) {
      throw makeOpError("DMZ_CONFLICT", "DMZ conflitante detectada antes do envio.", {
        preSend: !writeStarted,
      });
    }
    if (lastNatPlan.dmzPrecedence === "dmz_first") {
      throw makeOpError("DMZ_CONFLICT", "Ordem de regras específica/DMZ inválida.", {
        preSend: !writeStarted,
      });
    }

    const { wanSpec } = lastNatPlan.topo;
    const { mgmt, dstnat, primaryDmz } = lastNatPlan;
    const tag = buildDmzTag({ wan: wanSpec.comparable, internalIp });
    const excludeRuleIds = [];

    const existingDmzId = primaryDmz?.managed ? primaryDmz.rule?.[".id"] ?? null : null;

    // Exclude known WAN management ports via dstnat accept BEFORE blanket DMZ.
    const sortedPorts = [...mgmt.requiredExcludePorts].sort((a, b) => a - b);
    for (const port of sortedPorts) {
      const alreadyExists = dstnat.mgmtExcludeRules.some((ex) =>
        isValidMgmtExcludeRule(ex, {
          wanSpec,
          port,
          maxIndex: existingDmzId ? primaryDmz.index : Infinity,
          activeSpecificRules: dstnat.activeSpecificRules,
          blanketDmzs: dstnat.blanketDmzs,
        }),
      );
      if (alreadyExists) continue;
      const excludeTag = buildDmzMgmtExcludeTag({
        wan: wanSpec.comparable,
        port,
      });
      const excludeBody = {
        chain: "dstnat",
        action: "accept",
        protocol: "tcp",
        ...(wanSpec.kind === "ip"
          ? { "dst-address": wanSpec.routerAddress }
          : { "in-interface": wanSpec.interfaceName }),
        "dst-port": String(port),
        comment: excludeTag,
        ...(existingDmzId ? { "place-before": existingDmzId } : {}),
      };
      const createdEx = await safeRequest("PUT", "/ip/firewall/nat", {
        body: excludeBody,
        signal,
      });
      if (typeof createdEx?.[".id"] === "string") {
        excludeRuleIds.push(createdEx[".id"]);
      }
    }

    if (existingDmzId) {
      return { applied: true, ruleId: existingDmzId, excludeRuleIds, tag, reused: true };
    }

    const useNegativeMgmtDst = computeUseNegativeMgmtDst(wanSpec, mgmt);

    const dmzBody = {
      chain: "dstnat",
      action: "dst-nat",
      ...(wanSpec.kind === "ip"
        ? { "dst-address": wanSpec.routerAddress }
        : {
            "in-interface": wanSpec.interfaceName,
            ...(useNegativeMgmtDst ? { "dst-address": `!${mgmt.mgmtHost}` } : {}),
          }),
      "to-addresses": internalIp,
      comment: tag,
    };

    const created = await safeRequest("PUT", "/ip/firewall/nat", { body: dmzBody, signal });
    const ruleId =
      typeof created?.[".id"] === "string"
        ? created[".id"]
        : typeof created?.ret === "string"
          ? created.ret
          : null;
    return { applied: true, ruleId, excludeRuleIds, tag };
  }

  async function execute(req, options = {}) {
    if (!req || typeof req !== "object") {
      throw makeOpError("PRECONDITION_FAILED", "Requisição execute inválida.", {
        preSend: !writeStarted,
      });
    }
    return withSignal(options.signal, async (signal) => {
      if (req.type === "conntrack_clear") {
        return executeConntrackClear(signal);
      }
      if (req.type === "port_forward") {
        return executePortForward(req, signal);
      }
      if (req.type === "dmz") {
        return executeDmz(req, signal);
      }
      if (req.type === "port_forward_remove") {
        return executePortForwardRemove(req, signal);
      }
      if (req.type === "dmz_remove") {
        return executeDmzRemove(req, signal);
      }
      throw makeOpError("PRECONDITION_FAILED", "Tipo de operação não suportado.", {
        preSend: !writeStarted,
      });
    });
  }

  function verifyPortForwardSnapshot({
    natRules,
    filterRules,
    observedTopology,
    wanSpec,
    req,
  }) {
    const { protocol, externalPort, internalIp, internalPort } = req.parameters;
    const expectedTag = buildPortForwardTag({
      wan: wanSpec.comparable,
      protocol,
      externalPort,
      internalIp,
      internalPort,
    });
    const expectedId = req.executeResult?.ruleId ?? null;

    if (
      natRules.some((r) => r.chain === "dstnat" && !isDisabled(r) && isInvalid(r)) ||
      filterRules.some((r) => r.chain === "forward" && !isDisabled(r) && isInvalid(r))
    ) {
      const ourInvalid = natRules.find(
        (r) =>
          r.chain === "dstnat" &&
          !isDisabled(r) &&
          r.comment === expectedTag &&
          isInvalid(r) &&
          (!expectedId || r[".id"] === expectedId),
      );
      return { verified: false, transientInvalid: Boolean(ourInvalid) };
    }

    const matchingIdx = [];
    for (let i = 0; i < natRules.length; i += 1) {
      const r = natRules[i];
      if (r.chain !== "dstnat" || isDisabled(r)) continue;
      if (r.comment !== expectedTag) continue;
      if (expectedId && r[".id"] !== expectedId) continue;
      matchingIdx.push(i);
    }

    if (matchingIdx.length !== 1) {
      return { verified: false, transientInvalid: false };
    }

    const idx = matchingIdx[0];
    const rule = natRules[idx];
    const wanOk = ruleMatchesExactWanScope(rule, wanSpec);

    const exactMatch =
      rule.action === "dst-nat" &&
      parseProtocolSpec(rule.protocol).kind === protocol &&
      wanOk &&
      String(rule["dst-port"] ?? "").trim() === String(externalPort) &&
      parseIpAddress(rule["to-addresses"])?.normalized === internalIp &&
      String(rule["to-ports"] ?? "").trim() === String(internalPort) &&
      !hasAmbiguousTargetModifiers(rule);

    if (!exactMatch) {
      return { verified: false, transientInvalid: false };
    }

    const dstnat = analyzeDstnat(natRules, { wanSpec, observedTopology });
    if (dstnat.jumpConflict) {
      return { verified: false, transientInvalid: false };
    }

    // Our rule MUST precede any active blanket DMZ on overlapping WAN and not be shadowed.
    const dmzBeforeOurs = dstnat.blanketDmzs.some(
      (d) => d.matchesTargetWan && d.index < idx,
    );
    if (dmzBeforeOurs) {
      return { verified: false, transientInvalid: false };
    }
    const shadowedByOther = dstnat.activeSpecificRules.some((s) => {
      if (s.index === idx) return false;
      if (!s.wanMatch.matches) return false;
      return protoSpecsOverlap(s.protoSpec, protocol) && portSpecCoversPort(s.portSpec, externalPort);
    });
    const blockedByAccept =
      dstnat.activeAcceptRules.some((a) => {
        if (a.index >= idx || !a.wanMatch.matches) return false;
        return protoSpecsOverlap(a.protoSpec, protocol) && portSpecCoversPort(a.portSpec, externalPort);
      }) ||
      dstnat.mgmtExcludeRules.some((ex) => {
        if (ex.index >= idx || !ex.wanMatch.matches) return false;
        const exProto = parseProtocolSpec(ex.rule.protocol);
        return protoSpecsOverlap(exProto, protocol) && portSpecCoversPort(ex.portSpec, externalPort);
      });
    if (shadowedByOther || blockedByAccept) {
      return { verified: false, transientInvalid: false };
    }

    const filterCheck = isForwardFilterSafe(filterRules, {
      wanSpec,
      observedTopology,
      internalIp,
      protocol,
      internalPort,
    });
    return { verified: filterCheck.safe, transientInvalid: false };
  }

  function verifyDmzSnapshot({ natRules, filterRules, observedTopology, wanSpec, req }) {
    const { internalIp } = req.parameters;
    const expectedTag = buildDmzTag({ wan: wanSpec.comparable, internalIp });
    const expectedId = req.executeResult?.ruleId ?? null;

    const ourInvalid = natRules.find(
      (r) =>
        r.chain === "dstnat" &&
        !isDisabled(r) &&
        r.comment === expectedTag &&
        isInvalid(r) &&
        (!expectedId || r[".id"] === expectedId),
    );
    if (
      natRules.some((r) => r.chain === "dstnat" && !isDisabled(r) && isInvalid(r)) ||
      filterRules.some((r) => r.chain === "forward" && !isDisabled(r) && isInvalid(r))
    ) {
      return { verified: false, transientInvalid: Boolean(ourInvalid) };
    }

    const dstnat = analyzeDstnat(natRules, { wanSpec, observedTopology });
    if (dstnat.jumpConflict) {
      return { verified: false, transientInvalid: false };
    }

    const matchingDmzs = dstnat.blanketDmzs.filter((d) => d.matchesTargetWan);
    if (matchingDmzs.length !== 1) {
      return { verified: false, transientInvalid: false };
    }
    const dmzEntry = matchingDmzs[0];
    const dmzRule = dmzEntry.rule;
    const mgmt = buildManagementContext({
      optionsMgmt,
      observedTopology,
      filterRules,
      wanSpec,
    });
    const useNegativeMgmtDst = computeUseNegativeMgmtDst(wanSpec, mgmt);
    const dmzWanOk = ruleMatchesExactWanScope(dmzRule, wanSpec, {
      negatedHost: useNegativeMgmtDst ? mgmt.mgmtHost : null,
    });
    if (
      dmzEntry.invalidBlanket ||
      !dmzWanOk ||
      dmzEntry.rule.comment !== expectedTag ||
      dmzEntry.internalIp !== internalIp ||
      (expectedId && dmzEntry.rule[".id"] !== expectedId)
    ) {
      return { verified: false, transientInvalid: false };
    }

    // Specific rules must precede DMZ; no broad catch-all rule or active accept after DMZ.
    if (
      dstnat.activeSpecificRules.some(
        (s) => s.wanMatch.matches && (s.index > dmzEntry.index || isBroadDstnatRule(s)),
      ) ||
      dstnat.activeAcceptRules.some(
        (a) => a.wanMatch.matches && (a.index > dmzEntry.index || isBroadDstnatRule(a)),
      )
    ) {
      return { verified: false, transientInvalid: false };
    }

    if (
      mgmt.managementUnsafeFlag ||
      mgmt.unboundedWanInput ||
      (mgmt.mgmtOnWan && mgmt.requiredExcludePorts.size === 0)
    ) {
      return { verified: false, transientInvalid: false };
    }
    for (const port of mgmt.requiredExcludePorts) {
      const hasExclusion = dstnat.mgmtExcludeRules.some((ex) =>
        isValidMgmtExcludeRule(ex, {
          wanSpec,
          port,
          maxIndex: dmzEntry.index,
          activeSpecificRules: dstnat.activeSpecificRules,
          blanketDmzs: dstnat.blanketDmzs,
        }),
      );
      if (!hasExclusion) {
        return { verified: false, transientInvalid: false };
      }
    }

    const filterCheck = isForwardFilterSafe(filterRules, {
      wanSpec,
      observedTopology,
      internalIp,
      protocol: null,
      internalPort: null,
    });
    return { verified: filterCheck.safe, transientInvalid: false };
  }

  function verifyRemovalSnapshot({ natRules, wanSpec, req }) {
    if (req.type === "port_forward_remove") {
      const { tagged } = findManagedPortForward(natRules, wanSpec, req.parameters);
      return tagged.length === 0;
    }
    const expectedTag = buildDmzTag({
      wan: wanSpec.comparable,
      internalIp: req.parameters.internalIp,
    });
    const dmzStillThere = natRules.some(
      (r) => r.chain === "dstnat" && r.comment === expectedTag,
    );
    const exceptionStillThere = natRules.some((r) => isExactManagedMgmtExclude(r, wanSpec));
    return !dmzStillThere && !exceptionStillThere;
  }

  // Uma leitura da tabela conntrack para o verify: "cleared" (nenhuma entrada do snapshot
  // presente), "still_present" ou "unreadable" (resposta inválida ou entrada ilegível que
  // pode ser do snapshot; não melhora esperando).
  async function readConntrackVerifyOutcome(signal) {
    const currentRaw = await safeRequest("GET", "/ip/firewall/connection", { signal });
    if (!Array.isArray(currentRaw)) return "unreadable";

    // "Ainda presente" = a MESMA entrada do snapshot (ver isSameConnectionEntry): mesmo
    // `.id`, mesma tupla completa (protocolo, quatro endereços e quatro portas) e nenhuma
    // prova de recriação. Conexão nova com o mesmo par de IPs, ou até com a mesma tupla mas
    // `.id` diferente (ou recriada com o mesmo `.id`), é uma conexão legítima que surgiu
    // depois da limpeza e não invalida a confirmação.
    const snapshotIds = new Set(conntrackSnapshot.map((snap) => snap.id));
    const currentById = new Map();
    for (const entry of currentRaw) {
      const parsed = parseConnectionEntry(entry);
      if (parsed) {
        currentById.set(parsed.id, parsed);
        continue;
      }
      // Entrada ilegível: só é inofensiva se der para provar que não é do snapshot.
      const rawId = isPlainObject(entry) ? readConntrackText(entry[".id"]) : "";
      if (!rawId || snapshotIds.has(rawId)) return "unreadable";
    }

    const stillPresent = conntrackSnapshot.some((snap) =>
      isSameConnectionEntry(snap, currentById.get(snap.id)),
    );
    return stillPresent ? "still_present" : "cleared";
  }

  async function verify(req, options = {}) {
    if (!req || typeof req !== "object") {
      return { verified: false };
    }
    const isReconcile = req.reconcile === true;

    return withSignal(options.signal, async (signal) => {
      if (req.type === "conntrack_clear") {
        // Never confirm conntrack during reconciliation or without an executed snapshot.
        if (isReconcile || !Array.isArray(conntrackSnapshot) || !conntrackExecuted) {
          return { verified: false };
        }
        // O RouterOS remove a entrada de forma assíncrona depois do 204 do DELETE: enquanto
        // alguma entrada do snapshot continuar presente, relê a tabela até o limite de espera.
        // Uma entrada cujo DELETE não teve efeito continua presente e a operação fica
        // inconclusiva; se ela expirar sozinha durante a espera, o estado pedido (conexões do
        // snapshot fora da tabela) foi atingido do mesmo jeito.
        const startAt = Date.now();
        while (true) {
          const outcome = await readConntrackVerifyOutcome(signal);
          if (outcome === "cleared") {
            return { verified: true, clearedCount: lastConntrackClearedCount };
          }
          if (outcome !== "still_present") return { verified: false };
          const waitMs = Math.min(conntrackPollMs, conntrackWaitMs - (Date.now() - startAt));
          if (waitMs <= 0) return { verified: false };
          await sleepWithSignal(waitMs, signal);
        }
      }

      if (
        req.type !== "port_forward" &&
        req.type !== "dmz" &&
        req.type !== "port_forward_remove" &&
        req.type !== "dmz_remove"
      ) {
        return { verified: false };
      }

      let topo;
      try {
        topo = await probeTopologyAndValidate(req, signal);
      } catch (err) {
        if (err?.code === "TIMEOUT") throw err;
        return { verified: false };
      }

      if (req.type === "port_forward_remove" || req.type === "dmz_remove") {
        // Leitura positiva: a regra do painel (e, na DMZ, as exceções de gerência
        // criadas por ela) não pode mais aparecer na tabela NAT.
        const natRaw = await safeRequest("GET", "/ip/firewall/nat", { signal });
        if (!Array.isArray(natRaw) || natRaw.some((x) => !isPlainObject(x))) {
          return { verified: false };
        }
        return { verified: verifyRemovalSnapshot({ natRules: natRaw, wanSpec: topo.wanSpec, req }) };
      }

      const startAt = Date.now();
      const maxInvalidWait = isReconcile
        ? 0
        : verifyMaxWaitMs !== null && Number.isFinite(verifyMaxWaitMs)
          ? Math.max(0, verifyMaxWaitMs)
          : Math.min(MAX_VERIFY_INVALID_WAIT_MS, Math.floor(effectiveTimeoutMs * 0.35));
      const maxMissingWait = isReconcile
        ? 0
        : verifyMaxWaitMs !== null && Number.isFinite(verifyMaxWaitMs)
          ? Math.min(MAX_VERIFY_MISSING_WAIT_MS, Math.max(0, verifyMaxWaitMs))
          : Math.min(MAX_VERIFY_MISSING_WAIT_MS, Math.floor(effectiveTimeoutMs * 0.15));

      while (true) {
        const [natRaw, filterRaw] = await Promise.all([
          safeRequest("GET", "/ip/firewall/nat", { signal }),
          safeRequest("GET", "/ip/firewall/filter", { signal }),
        ]);
        if (!Array.isArray(natRaw) || !Array.isArray(filterRaw)) {
          return { verified: false };
        }
        if (natRaw.some((x) => !isPlainObject(x)) || filterRaw.some((x) => !isPlainObject(x))) {
          return { verified: false };
        }

        const check =
          req.type === "port_forward"
            ? verifyPortForwardSnapshot({
                natRules: natRaw,
                filterRules: filterRaw,
                observedTopology: topo.observed,
                wanSpec: topo.wanSpec,
                req,
              })
            : verifyDmzSnapshot({
                natRules: natRaw,
                filterRules: filterRaw,
                observedTopology: topo.observed,
                wanSpec: topo.wanSpec,
                req,
              });

        if (check.verified) {
          return { verified: true };
        }
        const budget = check.transientInvalid ? maxInvalidWait : maxMissingWait;
        const elapsed = Date.now() - startAt;
        if (isReconcile || elapsed >= budget) {
          return { verified: false };
        }
        const waitMs = Math.min(pollMs, budget - elapsed);
        if (waitMs <= 0) return { verified: false };
        await sleepWithSignal(waitMs, signal);
      }
    });
  }

  return {
    readState,
    execute,
    verify,
    listManagedRules,
  };
}
