// Keeping this helper free of resolver settings lets the migration CLI reuse it
// without loading the panel's configuration (which requires resolver secrets).
import { readFileSync } from "node:fs";

const POSTGRES_PROTOCOLS = new Set(["postgres:", "postgresql:"]);

// Errors name the variable only: the value may contain a password.
export function validateDatabaseUrl(value) {
  if (typeof value !== "string" || value.trim() === "")
    throw new Error("Configure DATABASE_URL.");
  const candidate = value.trim();
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error("DATABASE_URL inválida.");
  }
  if (
    !POSTGRES_PROTOCOLS.has(url.protocol) ||
    !url.hostname ||
    url.pathname.replace(/^\//, "") === ""
  )
    throw new Error("DATABASE_URL deve usar o protocolo postgres com host e banco.");
  return candidate;
}

export function databaseUrlFromEnv(env = process.env) {
  const file = env.DATABASE_URL_FILE;
  if (file) {
    let value;
    try {
      value = readFileSync(file, "utf8").trim();
    } catch {
      throw new Error("Não foi possível ler DATABASE_URL_FILE.");
    }
    return validateDatabaseUrl(value);
  }
  return validateDatabaseUrl(env.DATABASE_URL);
}

// Connection parameters that silently change the target of the pool (pg and
// libpq honour them over the URL parts). Identity comparisons must fail closed
// instead of trusting a URL that would connect somewhere else.
const TARGET_OVERRIDES = new Set([
  "host",
  "hostaddr",
  "port",
  "user",
  "password",
  "dbname",
  "service",
  "servicefile",
  "passfile",
]);
const LOOPBACK_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "0:0:0:0:0:0:0:1",
  "::ffff:127.0.0.1",
]);

// Canonical endpoint (host, port, database) for guard comparisons. Loopback
// spellings and a trailing dot are normalised; the user is deliberately not
// part of the identity because changing it does not point to another database.
export function databaseIdentity(value) {
  const candidate = validateDatabaseUrl(value);
  const url = new URL(candidate);
  for (const key of url.searchParams.keys())
    if (TARGET_OVERRIDES.has(key.toLowerCase()))
      throw new Error(
        `URL de banco inválida: o parâmetro ${key} altera o alvo da conexão.`,
      );
  let host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (LOOPBACK_HOSTS.has(host)) host = "loopback";
  return {
    host,
    port: url.port || "5432",
    database: decodeURIComponent(url.pathname.replace(/^\//, "")),
  };
}

export function sameDatabase(a, b) {
  const left = databaseIdentity(a),
    right = databaseIdentity(b);
  return (
    left.host === right.host &&
    left.port === right.port &&
    left.database === right.database
  );
}
