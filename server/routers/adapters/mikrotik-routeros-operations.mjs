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

function normalizeProtocol(raw) {
  if (raw === undefined || raw === null) return "all";
  const clean = String(raw).trim().toLowerCase();
  if (!clean || clean === "all" || clean === "any") return "all";
  if (clean === "6") return "tcp";
  if (clean === "17") return "udp";
  if (clean === "1") return "icmp";
  return clean;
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
      if (cidr && cidr.family === 4 && cidr.prefix === 32) {
        return { kind: "not_ip", ip: inner.slice(0, inner.indexOf("/")) };
      }
    }
    return { kind: "ambiguous" };
  }
  if (str.includes("-") || str.includes(",")) {
    return { kind: "ambiguous" };
  }
  if (str.includes("/")) {
    const cidr = parseCidr(str);
    if (!cidr || cidr.family !== 4) return { kind: "ambiguous" };
    if (cidr.prefix === 32) {
      const hostIp = parseIpAddress(str.slice(0, str.indexOf("/")));
      return hostIp ? { kind: "ip", ip: hostIp.normalized } : { kind: "ambiguous" };
    }
    return { kind: "cidr", cidr };
  }
  const ip = parseIpAddress(str);
  if (ip && ip.family === 4) {
    return { kind: "ip", ip: ip.normalized };
  }
  return { kind: "ambiguous" };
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
  if (
    rule.port !== undefined &&
    rule.port !== null &&
    String(rule.port).trim() !== ""
  ) {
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

function ruleCouldMatchWan(rule, wanSpec, observedTopology) {
  if (!wanSpec) {
    return { matches: true, ambiguous: true };
  }
  if (
    (typeof rule["in-interface-list"] === "string" && rule["in-interface-list"].trim()) ||
    (typeof rule["dst-address-list"] === "string" && rule["dst-address-list"].trim())
  ) {
    return { matches: true, ambiguous: true };
  }

  const rawInIf =
    typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
  if (rawInIf) {
    if (rawInIf.startsWith("!") || rawInIf.includes(",") || rawInIf.includes("*")) {
      if (wanSpec.kind === "interface" && rawInIf === `!${wanSpec.interfaceName}`) {
        return { matches: false, ambiguous: false };
      }
      return { matches: true, ambiguous: true };
    }
    if (wanSpec.kind === "interface") {
      if (rawInIf !== wanSpec.interfaceName) {
        return { matches: false, ambiguous: false };
      }
    } else {
      const knownIfForIp = observedTopology?.wanInterfacesByAddress?.[wanSpec.routerAddress];
      if (!knownIfForIp) {
        return { matches: true, ambiguous: true };
      }
      if (knownIfForIp !== rawInIf) {
        return { matches: false, ambiguous: false };
      }
    }
  }

  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (dstSpec.kind === "ambiguous") {
    return { matches: true, ambiguous: true };
  }
  if (dstSpec.kind === "ip") {
    if (wanSpec.kind === "ip") {
      if (dstSpec.ip !== wanSpec.routerAddress) {
        return { matches: false, ambiguous: false };
      }
    } else if (!rawInIf) {
      const wanAddrs = Array.isArray(observedTopology?.wanAddresses)
        ? observedTopology.wanAddresses
        : null;
      if (!wanAddrs) {
        return { matches: true, ambiguous: true };
      }
      if (!wanAddrs.includes(dstSpec.ip)) {
        return { matches: false, ambiguous: false };
      }
    }
  } else if (dstSpec.kind === "cidr") {
    if (wanSpec.kind === "ip") {
      if (!ipInCidr(wanSpec.routerAddress, dstSpec.cidr)) {
        return { matches: false, ambiguous: false };
      }
    } else {
      return { matches: true, ambiguous: true };
    }
  } else if (dstSpec.kind === "not_ip") {
    if (wanSpec.kind === "ip" && dstSpec.ip === wanSpec.routerAddress) {
      return { matches: false, ambiguous: false };
    }
  }

  const hasExactWan =
    (wanSpec.kind === "interface" && rawInIf === wanSpec.interfaceName) ||
    (wanSpec.kind === "ip" && dstSpec.kind === "ip" && dstSpec.ip === wanSpec.routerAddress);

  return { matches: true, ambiguous: !hasExactWan };
}

function extractRuleWanComparable(rule) {
  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (dstSpec.kind === "ip") return dstSpec.ip;
  const rawIf =
    typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
  if (rawIf && !rawIf.startsWith("!") && !rawIf.includes(",")) {
    return rawIf;
  }
  return null;
}

function hasAmbiguousTargetModifiers(rule) {
  if (
    (typeof rule["in-interface-list"] === "string" && rule["in-interface-list"].trim()) ||
    (typeof rule["dst-address-list"] === "string" && rule["dst-address-list"].trim()) ||
    (typeof rule["src-address-list"] === "string" && rule["src-address-list"].trim()) ||
    (typeof rule["src-address"] === "string" && rule["src-address"].trim()) ||
    (typeof rule["dst-address-type"] === "string" && rule["dst-address-type"].trim()) ||
    (typeof rule["in-bridge-port"] === "string" && rule["in-bridge-port"].trim()) ||
    (typeof rule["in-bridge-port-list"] === "string" && rule["in-bridge-port-list"].trim()) ||
    (typeof rule["connection-mark"] === "string" && rule["connection-mark"].trim()) ||
    (typeof rule["packet-mark"] === "string" && rule["packet-mark"].trim()) ||
    (typeof rule["routing-mark"] === "string" && rule["routing-mark"].trim())
  ) {
    return true;
  }
  const dstSpec = parseDstAddressSpec(rule["dst-address"]);
  if (dstSpec.kind === "ambiguous" || dstSpec.kind === "cidr") return true;
  const rawIf = typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
  if (rawIf && (rawIf.startsWith("!") || rawIf.includes(",") || rawIf.includes("*"))) {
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
  if (normalizeProtocol(rule.protocol) !== "all") return false;
  const portSpec = parseDstPortSpec(rule);
  if (portSpec.kind !== "all") return false;
  if (rule["to-ports"] !== undefined && String(rule["to-ports"]).trim() !== "") return false;
  return true;
}

function isForwardFilterSafe(filterRules, { wanSpec, internalIp, protocol, internalPort }) {
  for (const rule of filterRules) {
    if (rule.chain !== "forward" || isDisabled(rule)) continue;
    if (isInvalid(rule)) {
      return { safe: false, reason: "Regra inválida no filtro forward." };
    }
    const action = String(rule.action ?? "").trim().toLowerCase();
    const connState = String(rule["connection-state"] ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const natState = String(rule["connection-nat-state"] ?? "").trim().toLowerCase();

    if (action === "accept") {
      if (connState.length > 0 && !connState.includes("new")) continue;
      if (natState && natState !== "dstnat") continue;
      if (
        (typeof rule["in-interface-list"] === "string" && rule["in-interface-list"].trim()) ||
        (typeof rule["out-interface-list"] === "string" && rule["out-interface-list"].trim()) ||
        (typeof rule["src-address-list"] === "string" && rule["src-address-list"].trim()) ||
        (typeof rule["dst-address-list"] === "string" && rule["dst-address-list"].trim()) ||
        (typeof rule["src-address"] === "string" && rule["src-address"].trim()) ||
        (typeof rule["ipsec-policy"] === "string" && rule["ipsec-policy"].trim())
      ) {
        continue;
      }
      const inIf = typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
      if (inIf && (wanSpec?.kind !== "interface" || inIf !== wanSpec.interfaceName)) {
        continue;
      }
      const dstSpec = parseDstAddressSpec(rule["dst-address"]);
      if (dstSpec.kind === "ambiguous" || dstSpec.kind === "not_ip") continue;
      if (dstSpec.kind === "ip" && dstSpec.ip !== internalIp) continue;
      if (dstSpec.kind === "cidr" && !ipInCidr(internalIp, dstSpec.cidr)) continue;

      const ruleProto = normalizeProtocol(rule.protocol);
      if (ruleProto !== "all") {
        if (!protocol || ruleProto !== protocol) continue;
      }
      const portSpec = parseDstPortSpec(rule);
      if (portSpec.kind !== "all") {
        if (!internalPort || portSpec.kind === "ambiguous" || !portSpecCoversPort(portSpec, internalPort)) {
          continue;
        }
      }
      return { safe: true };
    }

    if (["drop", "reject", "tarpit", "jump"].includes(action) || !["log", "passthrough", "fasttrack-connection"].includes(action)) {
      if (connState.length > 0 && !connState.includes("new")) continue;
      if (natState === "!dstnat") continue;

      const inIf = typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
      if (
        inIf &&
        !inIf.startsWith("!") &&
        !inIf.includes(",") &&
        wanSpec?.kind === "interface" &&
        inIf !== wanSpec.interfaceName
      ) {
        continue;
      }
      const dstSpec = parseDstAddressSpec(rule["dst-address"]);
      if (dstSpec.kind === "ip" && dstSpec.ip !== internalIp) continue;
      if (dstSpec.kind === "cidr" && !ipInCidr(internalIp, dstSpec.cidr)) continue;
      if (dstSpec.kind === "not_ip" && dstSpec.ip === internalIp) continue;

      const ruleProto = normalizeProtocol(rule.protocol);
      if (protocol && ruleProto !== "all" && ruleProto !== protocol) continue;
      if (internalPort) {
        const portSpec = parseDstPortSpec(rule);
        if (portSpec.kind === "ports" && !portSpecCoversPort(portSpec, internalPort)) {
          continue;
        }
      }
      return { safe: false, reason: "Filtro forward bloqueia ou é ambíguo para o destino NAT." };
    }
  }
  return { safe: true };
}

function collectInputExposedManagement(filterRules, wanSpec, observedTopology) {
  const exposedPorts = new Set();
  let unboundedWanInput = false;

  for (const rule of filterRules) {
    if (rule.chain !== "input" || isDisabled(rule)) continue;
    if (isInvalid(rule)) {
      return { exposedPorts, unboundedWanInput: true };
    }
    const action = String(rule.action ?? "").trim().toLowerCase();
    const connState = String(rule["connection-state"] ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (connState.length > 0 && !connState.includes("new")) continue;

    if (action === "drop" || action === "reject") {
      const inIf = typeof rule["in-interface"] === "string" ? rule["in-interface"].trim() : "";
      const inList =
        typeof rule["in-interface-list"] === "string" ? rule["in-interface-list"].trim() : "";
      const dstAddr =
        typeof rule["dst-address"] === "string" ? rule["dst-address"].trim() : "";
      const proto = normalizeProtocol(rule.protocol);
      const portSpec = parseDstPortSpec(rule);
      const broadDrop =
        !dstAddr &&
        proto === "all" &&
        portSpec.kind === "all" &&
        (!inIf || (wanSpec?.kind === "interface" && inIf === wanSpec.interfaceName)) &&
        (!inList || inList === "!LAN" || inList === "WAN");
      if (broadDrop) break;
      continue;
    }

    if (action !== "accept") continue;
    const proto = normalizeProtocol(rule.protocol);
    if (proto === "icmp") continue;

    const wanMatch = ruleCouldMatchWan(rule, wanSpec, observedTopology);
    const hasWanConstraint =
      Boolean(rule["in-interface"] || rule["in-interface-list"] || rule["dst-address"] || rule["dst-address-list"]);
    if (!hasWanConstraint || !wanMatch.matches) continue;

    const portSpec = parseDstPortSpec(rule);
    if (proto !== "tcp" || portSpec.kind !== "ports") {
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

    if (tag?.kind === "dmz-mgmt-exclude") {
      if (!disabled) {
        mgmtExcludeRules.push({ index, rule, tag });
      }
      continue;
    }

    if (action === "log" || (action === "passthrough" && String(rule.passthrough ?? "yes") !== "no")) {
      continue;
    }

    const wanMatch = ruleCouldMatchWan(rule, wanSpec, observedTopology);
    const ruleWan = wanMatch.ambiguous ? null : extractRuleWanComparable(rule);
    const proto = normalizeProtocol(rule.protocol);
    const portSpec = parseDstPortSpec(rule);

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
        wan: ruleWan,
        matchesTargetWan: wanMatch.matches,
        internalIp: toIp?.family === 4 ? toIp.normalized : null,
        managed: tag?.kind === "dmz",
        tag,
        invalidBlanket,
      });
      continue;
    }

    if (!disabled && action === "accept") {
      activeAcceptRules.push({ index, rule, wanMatch, proto, portSpec });
      if (portSpec.kind === "all" && wanMatch.matches) {
        portForwards.push({
          id: rule[".id"] ?? null,
          enabled: true,
          wan: null,
          protocol: proto,
          allPorts: true,
          conflict: true,
        });
      } else if (wanMatch.matches) {
        for (const item of portSpec.items) {
          portForwards.push({
            id: rule[".id"] ?? null,
            enabled: true,
            wan: wanMatch.ambiguous ? null : ruleWan,
            protocol: proto,
            ...(item.port !== undefined
              ? { externalPort: item.port }
              : { externalPortStart: item.start, externalPortEnd: item.end }),
            conflict: true,
          });
        }
        if (portSpec.kind === "ambiguous") {
          portForwards.push({
            id: rule[".id"] ?? null,
            enabled: true,
            wan: null,
            protocol: proto,
            allPorts: true,
            conflict: true,
          });
        }
      }
      continue;
    }

    const ambiguousTarget = hasAmbiguousTargetModifiers(rule);
    const unsupportedAction = !["dst-nat", "redirect", "netmap", "same"].includes(action);
    const ruleConflict =
      ambiguousTarget ||
      unsupportedAction ||
      action !== "dst-nat" ||
      portSpec.kind === "ambiguous";

    if (!disabled) {
      activeSpecificRules.push({ index, rule, wanMatch, proto, portSpec });
    }

    const toIp = parseIpAddress(rule["to-addresses"]);
    const internalIp = toIp?.family === 4 ? toIp.normalized : null;
    const toPortsRaw = rule["to-ports"] !== undefined ? Number(rule["to-ports"]) : null;
    const internalPort =
      Number.isInteger(toPortsRaw) && toPortsRaw >= 1 && toPortsRaw <= 65535
        ? toPortsRaw
        : null;

    if (portSpec.kind === "all" || portSpec.kind === "ambiguous") {
      portForwards.push({
        id: rule[".id"] ?? null,
        enabled: !disabled,
        wan: wanMatch.ambiguous ? null : ruleWan,
        protocol: proto,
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
          wan: wanMatch.ambiguous ? null : ruleWan,
          protocol: proto,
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

  return {
    portForwards,
    blanketDmzs,
    mgmtExcludeRules,
    activeSpecificRules,
    activeAcceptRules,
  };
}

function hasPortForwardConflict(portForwards, { protocol, externalPort, wanComparable }) {
  const wildcardProtos = new Set(["all", "any", "both", "tcp/udp", "tcp+udp", "", "*", "unknown"]);
  return portForwards.some((rule) => {
    if (rule.enabled === false) return false;
    const sameWan = !rule.wan || !wanComparable || rule.wan === wanComparable;
    if (!sameWan) return false;
    const proto = String(rule.protocol ?? "").trim().toLowerCase();
    const protoMatches = proto === protocol || wildcardProtos.has(proto);
    if (!protoMatches) return false;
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

function connectionTupleKey(entry) {
  if (!isPlainObject(entry)) return null;
  const id = typeof entry[".id"] === "string" ? entry[".id"].trim() : "";
  const protocol = typeof entry.protocol === "string" ? entry.protocol.trim().toLowerCase() : "";
  const src = typeof entry["src-address"] === "string" ? entry["src-address"].trim() : "";
  const dst = typeof entry["dst-address"] === "string" ? entry["dst-address"].trim() : "";
  if (!id || !protocol || !src || !dst) return null;
  const rSrc =
    typeof entry["reply-src-address"] === "string" ? entry["reply-src-address"].trim() : "";
  const rDst =
    typeof entry["reply-dst-address"] === "string" ? entry["reply-dst-address"].trim() : "";
  return {
    id,
    tupleKey: `${protocol}|${src}|${dst}|${rSrc}|${rDst}`,
  };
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
  const optionsMgmt = { managementHost, managementPort };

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
              ex.tag.port === externalPort &&
              ex.tag.wan === topo.wanSpec.comparable &&
              (!ex.tag.host ||
                topo.wanSpec.kind !== "ip" ||
                ex.tag.host === topo.wanSpec.routerAddress),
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

    const dmzConflict = Boolean(
      multipleDmzs ||
        acceptAfterDmz ||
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
      : { enabled: false, internalIp: null, wan: topo.wanSpec.comparable };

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
        for (const entry of entries) {
          const parsed = connectionTupleKey(entry);
          if (!parsed) {
            throw makeOpError(
              "PRECONDITION_FAILED",
              "Entrada conntrack sem id ou tupla válida.",
              { preSend: !writeStarted },
            );
          }
          snapshot.push(parsed);
        }
        conntrackSnapshot = snapshot;
        conntrackExecuted = false;
        return {
          conntrackEntries: snapshot.length,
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

      throw makeOpError("PRECONDITION_FAILED", "Tipo de operação não suportado.", {
        preSend: !writeStarted,
      });
    });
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
      const parsed = connectionTupleKey(entry);
      if (parsed) currentById.set(parsed.id, parsed.tupleKey);
    }

    let clearedCount = 0;
    for (const snap of conntrackSnapshot) {
      if (signal.aborted) {
        throw makeOpError("TIMEOUT", "Tempo limite esgotado antes de concluir conntrack.", {
          preSend: !writeStarted,
        });
      }
      if (currentById.get(snap.id) !== snap.tupleKey) {
        // ID expired or recycled for a different tuple -> never delete!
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
      const alreadyExists = dstnat.mgmtExcludeRules.some(
        (ex) =>
          ex.tag.wan === wanSpec.comparable &&
          ex.tag.port === port &&
          (!existingDmzId || ex.index < primaryDmz.index),
      );
      if (alreadyExists) continue;
      const excludeTag = buildDmzMgmtExcludeTag({
        wan: wanSpec.comparable,
        port,
        host: mgmt.mgmtHost ?? "",
      });
      const excludeBody = {
        chain: "dstnat",
        action: "accept",
        protocol: "tcp",
        ...(wanSpec.kind === "ip"
          ? { "dst-address": wanSpec.routerAddress }
          : {
              "in-interface": wanSpec.interfaceName,
              ...(mgmt.mgmtHost ? { "dst-address": mgmt.mgmtHost } : {}),
            }),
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

    const useNegativeMgmtDst =
      wanSpec.kind === "interface" &&
      mgmt.mgmtHost &&
      !mgmt.mgmtOnWan &&
      Array.isArray(mgmt.wanAddresses) &&
      !mgmt.wanAddresses.includes(mgmt.mgmtHost);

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
    const wanOk =
      wanSpec.kind === "ip"
        ? parseDstAddressSpec(rule["dst-address"]).kind === "ip" &&
          parseDstAddressSpec(rule["dst-address"]).ip === wanSpec.routerAddress &&
          !rule["in-interface"]
        : String(rule["in-interface"] ?? "").trim() === wanSpec.interfaceName &&
          !rule["dst-address"];

    const exactMatch =
      rule.action === "dst-nat" &&
      normalizeProtocol(rule.protocol) === protocol &&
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
      const protoOk = s.proto === "all" || s.proto === protocol;
      return protoOk && portSpecCoversPort(s.portSpec, externalPort);
    });
    const blockedByAccept = dstnat.activeAcceptRules.some((a) => {
      if (a.index >= idx || !a.wanMatch.matches) return false;
      const protoOk = a.proto === "all" || a.proto === protocol;
      return protoOk && portSpecCoversPort(a.portSpec, externalPort);
    });
    if (shadowedByOther || blockedByAccept) {
      return { verified: false, transientInvalid: false };
    }

    const filterCheck = isForwardFilterSafe(filterRules, {
      wanSpec,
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
    const dstSpec = parseDstAddressSpec(dmzRule["dst-address"]);
    const mgmt = buildManagementContext({
      optionsMgmt,
      observedTopology,
      filterRules,
      wanSpec,
    });
    const dmzWanOk =
      wanSpec.kind === "ip"
        ? dstSpec.kind === "ip" &&
          dstSpec.ip === wanSpec.routerAddress &&
          !dmzRule["in-interface"]
        : String(dmzRule["in-interface"] ?? "").trim() === wanSpec.interfaceName &&
          (dstSpec.kind === "any" ||
            (dstSpec.kind === "not_ip" && mgmt.mgmtHost && dstSpec.ip === mgmt.mgmtHost));
    if (
      dmzEntry.invalidBlanket ||
      !dmzWanOk ||
      dmzEntry.rule.comment !== expectedTag ||
      dmzEntry.internalIp !== internalIp ||
      (expectedId && dmzEntry.rule[".id"] !== expectedId)
    ) {
      return { verified: false, transientInvalid: false };
    }

    // Specific rules must precede DMZ; no active accept after DMZ.
    if (
      dstnat.activeSpecificRules.some((s) => s.wanMatch.matches && s.index > dmzEntry.index) ||
      dstnat.activeAcceptRules.some((a) => a.wanMatch.matches && a.index > dmzEntry.index)
    ) {
      return { verified: false, transientInvalid: false };
    }

    if (mgmt.managementUnsafeFlag || mgmt.unboundedWanInput) {
      return { verified: false, transientInvalid: false };
    }
    for (const port of mgmt.requiredExcludePorts) {
      const hasExclusion = dstnat.mgmtExcludeRules.some(
        (ex) =>
          ex.tag.wan === wanSpec.comparable &&
          ex.tag.port === port &&
          ex.index < dmzEntry.index &&
          ex.rule.action === "accept" &&
          normalizeProtocol(ex.rule.protocol) === "tcp" &&
          String(ex.rule["dst-port"] ?? "").trim() === String(port),
      );
      if (!hasExclusion) {
        return { verified: false, transientInvalid: false };
      }
    }

    const filterCheck = isForwardFilterSafe(filterRules, {
      wanSpec,
      internalIp,
      protocol: null,
      internalPort: null,
    });
    return { verified: filterCheck.safe, transientInvalid: false };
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
        const currentRaw = await safeRequest("GET", "/ip/firewall/connection", { signal });
        if (!Array.isArray(currentRaw)) return { verified: false };

        const currentTuples = new Set();
        for (const entry of currentRaw) {
          const parsed = connectionTupleKey(entry);
          if (!parsed) return { verified: false };
          currentTuples.add(parsed.tupleKey);
        }

        const stillPresent = conntrackSnapshot.some((snap) =>
          currentTuples.has(snap.tupleKey),
        );
        return stillPresent
          ? { verified: false }
          : { verified: true, clearedCount: lastConntrackClearedCount };
      }

      if (req.type !== "port_forward" && req.type !== "dmz") {
        return { verified: false };
      }

      let topo;
      try {
        topo = await probeTopologyAndValidate(req, signal);
      } catch (err) {
        if (err?.code === "TIMEOUT") throw err;
        return { verified: false };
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
  };
}
