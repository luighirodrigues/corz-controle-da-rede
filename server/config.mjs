import { isIP } from "node:net";
import { readFileSync } from "node:fs";
import { databaseUrlFromEnv } from "./database-url.mjs";
import {
  ipInCidr,
  isForbiddenCidr,
  isForbiddenIp,
  parseCidr,
  parseIpLiteral,
} from "./routers/network.mjs";
import { buildHttpsTrustOptions } from "./routers/adapters/mikrotik-routeros.mjs";

// Literal private IPs only (RFC 1918, CGNAT/VPN overlay, IPv6 ULA); hostnames could resolve anywhere.
function privateAddress(host) {
  const ip = host.replace(/^\[|\]$/g, "");
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  return isIP(ip) === 6 && /^f[cd]/i.test(ip);
}

export function loadConfig(env = process.env) {
  env = { ...env };
  for (const name of [
    "MFA_KEY",
    "RESOLVER_PASSWORD",
    "SETUP_TOKEN",
    "ROUTER_CREDENTIAL_KEY",
    "ROUTER_HTTPS_TRUST_PROFILES",
  ])
    if (env[`${name}_FILE`])
      env[name] = readFileSync(env[`${name}_FILE`], "utf8").trim();
  const integer = (name, fallback, min, max) => {
    const value = Number(env[name] ?? fallback);
    if (!Number.isInteger(value) || value < min || value > max)
      throw new Error(`${name} inválido.`);
    return value;
  };
  const url = (name, fallback, originOnly = false) => {
    let value;
    try {
      value = new URL(env[name] ?? fallback);
    } catch {
      throw new Error(`${name} inválido.`);
    }
    if (
      !["http:", "https:"].includes(value.protocol) ||
      value.username ||
      value.password ||
      value.search ||
      value.hash ||
      (originOnly && value.pathname !== "/")
    )
      throw new Error(`${name} inválido.`);
    return originOnly ? value.origin : value.href.replace(/\/$/, "");
  };
  const nodeEnv = env.NODE_ENV ?? "development";
  if (!["development", "production", "test"].includes(nodeEnv))
    throw new Error("NODE_ENV inválido.");
  const appOrigin = url("APP_ORIGIN", "http://localhost:3080", true);
  const secureDefault = appOrigin.startsWith("https:");
  if (
    env.COOKIE_SECURE !== undefined &&
    !["true", "false"].includes(env.COOKIE_SECURE)
  )
    throw new Error("COOKIE_SECURE inválido.");
  const cookieSecure =
    env.COOKIE_SECURE === undefined
      ? secureDefault
      : env.COOKIE_SECURE === "true";
  if (cookieSecure !== secureDefault)
    throw new Error("COOKIE_SECURE deve corresponder ao HTTPS de APP_ORIGIN.");
  const host = env.HOST ?? "127.0.0.1";
  if (!isIP(host) && host !== "localhost")
    throw new Error("HOST deve ser IP ou localhost.");
  const resolverUsername = env.RESOLVER_USERNAME,
    resolverPassword = env.RESOLVER_PASSWORD;
  if (
    !resolverUsername ||
    !resolverPassword ||
    /[\r\n:]/.test(resolverUsername) ||
    /[\r\n]/.test(resolverPassword)
  )
    throw new Error("Configure RESOLVER_USERNAME e RESOLVER_PASSWORD.");
  const setupToken = env.SETUP_TOKEN;
  if (
    nodeEnv !== "production" &&
    (typeof setupToken !== "string" ||
      setupToken.length < 24 ||
      setupToken.length > 256)
  )
    throw new Error("SETUP_TOKEN exige entre 24 e 256 caracteres.");
  const databaseUrl = databaseUrlFromEnv(env);
  const resolverUrl = url("RESOLVER_URL", undefined),
    resolverHost = new URL(resolverUrl).hostname;
  if (nodeEnv === "production" && !appOrigin.startsWith("https:"))
    throw new Error("APP_ORIGIN exige HTTPS em produção.");
  if (
    nodeEnv === "production" &&
    !resolverUrl.startsWith("https:") &&
    !(
      env.RESOLVER_LOOPBACK_TUNNEL === "true" &&
      ["127.0.0.1", "[::1]"].includes(resolverHost)
    ) &&
    !(env.RESOLVER_PRIVATE_HTTP === "true" && privateAddress(resolverHost))
  )
    throw new Error(
      "RESOLVER_URL exige HTTPS, túnel loopback ou RESOLVER_PRIVATE_HTTP=true com IP privado.",
    );
  const mfaKey = env.MFA_KEY;
  if (!mfaKey || Buffer.from(mfaKey, "base64").length !== 32)
    throw new Error("Configure MFA_KEY_FILE com chave base64 de 32 bytes.");
  const trustedProxies = (env.TRUSTED_PROXIES ?? "").split(",").filter(Boolean);
  if (trustedProxies.some((ip) => !isIP(ip)))
    throw new Error("TRUSTED_PROXIES exige endereços IP explícitos.");

  let routerCredentialKey = null;
  if (env.ROUTER_CREDENTIAL_KEY !== undefined && env.ROUTER_CREDENTIAL_KEY !== "") {
    if (
      !/^[A-Za-z0-9+/]+={0,2}$/.test(env.ROUTER_CREDENTIAL_KEY) ||
      Buffer.from(env.ROUTER_CREDENTIAL_KEY, "base64").length !== 32
    )
      throw new Error(
        "Configure ROUTER_CREDENTIAL_KEY_FILE com chave base64 de 32 bytes.",
      );
    routerCredentialKey = env.ROUTER_CREDENTIAL_KEY;
  } else if (env.ROUTER_CREDENTIAL_KEY_FILE) {
    throw new Error(
      "Configure ROUTER_CREDENTIAL_KEY_FILE com chave base64 de 32 bytes.",
    );
  }

  const routerManagementCidrs = (env.ROUTER_MANAGEMENT_CIDRS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((entry) => {
      const parsed = parseCidr(entry, {
        allowHostBits: false,
        allowDefaultRoute: false,
        label: "ROUTER_MANAGEMENT_CIDRS",
      });
      if (isForbiddenCidr(parsed))
        throw new Error("ROUTER_MANAGEMENT_CIDRS não pode incluir faixas especiais proibidas.");
      return parsed.canonical;
    });

  let routerHttpsTrustProfiles = {};
  if (env.ROUTER_HTTPS_TRUST_PROFILES) {
    let rawProfiles;
    try {
      rawProfiles = JSON.parse(env.ROUTER_HTTPS_TRUST_PROFILES);
    } catch {
      throw new Error("ROUTER_HTTPS_TRUST_PROFILES inválido.");
    }
    if (!rawProfiles || typeof rawProfiles !== "object" || Array.isArray(rawProfiles))
      throw new Error("ROUTER_HTTPS_TRUST_PROFILES inválido.");
    for (const [name, spec] of Object.entries(rawProfiles)) {
      if (!/^[a-zA-Z0-9._-]{1,64}$/.test(name) || !spec || typeof spec !== "object" || Array.isArray(spec))
        throw new Error("ROUTER_HTTPS_TRUST_PROFILES inválido.");
      const normalized = { ...spec };
      if (typeof normalized.caFile === "string" && normalized.caFile) {
        normalized.caPem = readFileSync(normalized.caFile, "utf8");
      }
      buildHttpsTrustOptions(normalized);
      routerHttpsTrustProfiles[name] = normalized;
    }
  }

  let routerCompanyRoutes = {};
  if (env.ROUTER_COMPANY_ROUTES) {
    let rawRoutes;
    try {
      rawRoutes = JSON.parse(env.ROUTER_COMPANY_ROUTES);
    } catch {
      throw new Error("ROUTER_COMPANY_ROUTES inválido.");
    }
    if (!rawRoutes || typeof rawRoutes !== "object" || Array.isArray(rawRoutes))
      throw new Error("ROUTER_COMPANY_ROUTES inválido.");
    for (const [companyKey, entry] of Object.entries(rawRoutes)) {
      if (!/^[1-9]\d*$/.test(companyKey) || !entry || typeof entry !== "object" || Array.isArray(entry))
        throw new Error("ROUTER_COMPANY_ROUTES inválido.");
      if (typeof entry.routeId !== "string" || !entry.routeId.trim() || entry.routeId.length > 64)
        throw new Error("ROUTER_COMPANY_ROUTES inválido.");
      const cidrs = Array.isArray(entry.cidrs)
        ? entry.cidrs.map((c) => {
            const parsed = parseCidr(c, { label: "ROUTER_COMPANY_ROUTES" });
            if (isForbiddenCidr(parsed))
              throw new Error("ROUTER_COMPANY_ROUTES não pode incluir faixas proibidas.");
            return parsed.canonical;
          })
        : [];
      routerCompanyRoutes[companyKey] = { routeId: entry.routeId.trim(), cidrs };
    }
  }

  function readRouterBenchHost(name) {
    if (env[name] === undefined || env[name] === "") return null;
    let benchIp;
    try {
      benchIp = parseIpLiteral(env[name], name);
    } catch {
      throw new Error(`${name} exige um endereço IP literal válido.`);
    }
    if (isForbiddenIp(benchIp)) {
      throw new Error(`${name} não pode usar faixa de IP especial proibida.`);
    }
    if (
      !routerManagementCidrs.some((cidr) =>
        ipInCidr(benchIp, parseCidr(cidr, { label: "ROUTER_MANAGEMENT_CIDRS" })),
      )
    ) {
      throw new Error(`${name} deve pertencer a ROUTER_MANAGEMENT_CIDRS.`);
    }
    return benchIp.canonical;
  }

  if (nodeEnv === "production" && env.ROUTER_MIKROTIK_BENCH_HOST) {
    throw new Error("ROUTER_MIKROTIK_BENCH_HOST não é permitido em produção.");
  }
  const routerMikrotikBenchHost = readRouterBenchHost("ROUTER_MIKROTIK_BENCH_HOST");
  const routerMikrotikConntrackBenchHost = readRouterBenchHost("ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST");
  const routerMikrotikNatBenchHost = readRouterBenchHost("ROUTER_MIKROTIK_NAT_BENCH_HOST");
  const routerHuaweiNatBenchHost = readRouterBenchHost("ROUTER_HUAWEI_NAT_BENCH_HOST");
  if (routerMikrotikBenchHost && routerMikrotikNatBenchHost) {
    throw new Error(
      "Use apenas ROUTER_MIKROTIK_BENCH_HOST ou ROUTER_MIKROTIK_NAT_BENCH_HOST.",
    );
  }

  return {
    nodeEnv,
    mfaKey,
    trustedProxies,
    port: integer("PORT", 3080, 1, 65535),
    host,
    appOrigin,
    cookieSecure,
    resolverUrl,
    resolverUsername,
    resolverPassword,
    setupToken,
    databaseUrl,
    databasePlaintextHost: env.DATABASE_PLAINTEXT_HOST ?? "",
    syncIntervalSeconds: integer("SYNC_INTERVAL_SECONDS", 30, 5, 86400),
    retentionDays: integer("RETENTION_DAYS", 90, 1, 3650),
    requestTimeoutMs: 8000,
    routerCredentialKey,
    routerManagementCidrs,
    routerConnectTimeoutMs: integer("ROUTER_CONNECT_TIMEOUT_MS", 5000, 500, 30000),
    routerReconcileIntervalSeconds: integer("ROUTER_RECONCILE_INTERVAL_SECONDS", 60, 10, 3600),
    routerHttpsTrustProfiles,
    routerCompanyRoutes,
    routerMikrotikBenchHost,
    routerMikrotikConntrackBenchHost,
    routerMikrotikNatBenchHost,
    routerHuaweiNatBenchHost,
  };
}
