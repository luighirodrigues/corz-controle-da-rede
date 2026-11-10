import { resolve } from "node:path";
import { isIP } from "node:net";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";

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
  for (const name of ["MFA_KEY", "RESOLVER_PASSWORD", "SETUP_TOKEN"])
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
  const dbPath =
    env.DB_PATH ?? resolve(homedir(), ".corz-private", "corz.sqlite");
  if (!dbPath || dbPath.includes("\0")) throw new Error("DB_PATH inválido.");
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
    dbPath: resolve(dbPath),
    syncIntervalSeconds: integer("SYNC_INTERVAL_SECONDS", 30, 5, 86400),
    retentionDays: integer("RETENTION_DAYS", 90, 1, 3650),
    requestTimeoutMs: 8000,
  };
}
