// Keeping this helper free of resolver settings lets the migration CLI reuse it
// without loading the panel's configuration (which requires resolver secrets).
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { lookup } from "node:dns/promises";
import { randomBytes } from "node:crypto";
import { userInfo, tmpdir } from "node:os";
import { join } from "node:path";

const POSTGRES_PROTOCOLS = new Set(["postgres:", "postgresql:"]);

// Parameters that the app understands and forwards identically to node-postgres
// and libpq. Anything else (`host`, `port`, `hostaddr`, `user`, `password`,
// `dbname`, `service`, `passfile`, `options`, ...) could redirect the effective
// connection away from the endpoint validated by the restore guard.
const ALLOWED_PARAMETERS = new Set([
  "sslmode",
  "sslrootcert",
  "sslcert",
  "sslkey",
  "sslcrl",
  "application_name",
  "connect_timeout",
]);

// Connection parameters that silently change the target of the pool (pg and
// libpq honour them over the URL parts). They are refused with an explicit
// message so identity comparisons fail closed instead of trusting a URL that
// would connect somewhere else.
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
  "options",
]);

const TLS_MODES = new Set(["disable", "require", "verify-ca", "verify-full"]);

function variableName(options) {
  return options?.variable ?? "DATABASE_URL";
}

export function normalizeDatabaseUrl(value, options = {}) {
  const name = variableName(options);
  if (typeof value !== "string" || value.trim() === "")
    throw new Error(`Configure ${name}.`);
  const candidate = value.trim();
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error(`${name} inválida.`);
  }
  let database;
  let user;
  let password;
  try {
    database = decodeURIComponent(url.pathname.replace(/^\//, ""));
    user = url.username ? decodeURIComponent(url.username) : undefined;
    password = url.password ? decodeURIComponent(url.password) : undefined;
  } catch {
    throw new Error(`${name} inválida.`);
  }
  if (
    !POSTGRES_PROTOCOLS.has(url.protocol) ||
    !url.hostname ||
    database === ""
  )
    throw new Error(`${name} deve usar o protocolo postgres com host e banco.`);
  if (url.hash) throw new Error(`${name} não pode conter fragmento.`);

  const seen = new Set();
  for (const [parameter] of url.searchParams) {
    const label = /^[a-z][a-z0-9_]*$/.test(parameter)
      ? parameter
      : "desconhecido";
    if (seen.has(parameter))
      throw new Error(`${name} contém o parâmetro duplicado ${label}.`);
    seen.add(parameter);
    if (!ALLOWED_PARAMETERS.has(parameter))
      throw new Error(
        TARGET_OVERRIDES.has(parameter)
          ? `${name} contém o parâmetro de conexão não suportado ${label}, que altera o alvo da conexão.`
          : `${name} contém o parâmetro de conexão não suportado ${label}.`,
      );
  }

  const sslmode = url.searchParams.get("sslmode")?.toLowerCase();
  if (sslmode && !TLS_MODES.has(sslmode))
    throw new Error(`sslmode inválido em ${name}.`);
  const port = url.port || "5432";
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)
    throw new Error(`porta inválida em ${name}.`);
  const connectTimeout = url.searchParams.get("connect_timeout");
  if (
    connectTimeout !== null &&
    (!/^\d+$/.test(connectTimeout) || Number(connectTimeout) < 1)
  )
    throw new Error(`connect_timeout inválido em ${name}.`);

  return {
    url: candidate,
    host: url.hostname.replace(/^\[|\]$/g, ""),
    port,
    database,
    user,
    password,
    sslmode,
    sslrootcert: url.searchParams.get("sslrootcert") ?? undefined,
    sslcert: url.searchParams.get("sslcert") ?? undefined,
    sslkey: url.searchParams.get("sslkey") ?? undefined,
    sslcrl: url.searchParams.get("sslcrl") ?? undefined,
    applicationName: url.searchParams.get("application_name") ?? undefined,
    connectTimeout: connectTimeout === null ? undefined : Number(connectTimeout),
  };
}

// Errors name the variable only: the value may contain a password.
export function validateDatabaseUrl(value, options = {}) {
  return normalizeDatabaseUrl(value, options).url;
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

// `localhost`, `127.0.0.0/8`, `::1` and a trailing dot all identify the same
// loopback endpoint. Keeping a single canonical label makes the textual guard
// reject aliases even before DNS is consulted.
export function canonicalHost(host) {
  const value = String(host ?? "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  if (
    value === "localhost" ||
    value === "::1" ||
    value === "0:0:0:0:0:0:0:1" ||
    (isIP(value) === 4 && value.startsWith("127."))
  )
    return "loopback";
  return value;
}

export function isLoopbackHost(host) {
  return canonicalHost(host) === "loopback";
}

// A single normalized configuration feeds the pool and every PostgreSQL tool,
// so the checked endpoint and the connected endpoint cannot diverge.
export function postgresConnectionConfig(value, options = {}) {
  const config = normalizeDatabaseUrl(value, options);
  const loopback = isLoopbackHost(config.host);
  const sslmode = config.sslmode ?? (loopback ? "disable" : undefined);
  const plaintextHost = canonicalHost(
    options.plaintextHost ?? process.env.DATABASE_PLAINTEXT_HOST,
  );
  // An operator can allow plaintext for one exact hostname on the private
  // network. Every other non-loopback connection requires verified TLS.
  const allowsPlaintext =
    sslmode === "disable" && canonicalHost(config.host) === plaintextHost;
  if (!loopback && sslmode !== "verify-full" && !allowsPlaintext)
    throw new Error(
      `${variableName(options)} com host remoto exige sslmode=verify-full ou sslmode=disable com DATABASE_PLAINTEXT_HOST igual ao host privado.`,
    );
  if (
    sslmode === "disable" &&
    (config.sslrootcert || config.sslcert || config.sslkey || config.sslcrl)
  )
    throw new Error(
      `${variableName(options)} não pode combinar sslmode=disable com certificados TLS.`,
    );
  return { ...config, sslmode, applicationName: options.applicationName ?? config.applicationName };
}

function readTlsFile(file, parameter) {
  try {
    return readFileSync(file);
  } catch {
    throw new Error(`Não foi possível ler ${parameter} da DATABASE_URL.`);
  }
}

function sslOptions(config) {
  if (config.sslmode === "disable") return false;
  const ssl = { rejectUnauthorized: config.sslmode !== "require" };
  if (config.sslmode === "verify-ca") ssl.checkServerIdentity = () => undefined;
  if (config.sslrootcert) ssl.ca = readTlsFile(config.sslrootcert, "sslrootcert");
  if (config.sslcert) ssl.cert = readTlsFile(config.sslcert, "sslcert");
  if (config.sslkey) ssl.key = readTlsFile(config.sslkey, "sslkey");
  if (config.sslcrl) ssl.crl = readTlsFile(config.sslcrl, "sslcrl");
  return ssl;
}

// node-postgres rejects TLS by default, does not read libpq's environment and
// never consults ~/.pgpass. Building its options from the same normalized
// configuration keeps both clients on the same endpoint, credential source and
// TLS policy. The OS user and the configured password (empty when absent) are
// the only credential inputs the pool uses.
function osUser() {
  try {
    return userInfo().username;
  } catch {
    return undefined;
  }
}

export function pgConnectionConfig(value, options = {}) {
  const config = postgresConnectionConfig(value, options);
  return {
    host: config.host,
    port: Number(config.port),
    database: config.database,
    user: config.user ?? osUser(),
    password: config.password ?? "",
    ssl: sslOptions(config),
    ...(config.applicationName
      ? { application_name: config.applicationName }
      : {}),
    ...(config.connectTimeout
      ? { connectionTimeoutMillis: config.connectTimeout * 1000 }
      : {}),
    ...(options.options ? { options: options.options } : {}),
  };
}

// libpq reads the connection from PG* variables, so credentials never appear in
// process arguments or logs. Every inherited PG* override is removed first, and
// the values are derived from the same normalized configuration as the pool.
export function postgresProcessEnv(databaseUrl, extra = {}) {
  const config = postgresConnectionConfig(databaseUrl);
  const env = { ...process.env, ...extra };
  for (const name of Object.keys(env)) if (name.startsWith("PG")) delete env[name];
  env.PGHOST = config.host;
  env.PGPORT = config.port;
  env.PGDATABASE = config.database;
  if (config.user !== undefined) env.PGUSER = config.user;
  if (config.password !== undefined) env.PGPASSWORD = config.password;
  // libpq treats a missing or empty PGPASSWORD as permission to read
  // PGPASSFILE/~/.pgpass (fe-connect.c). Point PGPASSFILE at a per-process path
  // that is never created, so a host/user/database match in the operator's
  // password file cannot silently supply a credential the pool does not use.
  // The tools run with --no-password/-w and therefore fail closed.
  env.PGPASSFILE = join(
    tmpdir(),
    `corz-no-pgpass-${process.pid}-${randomBytes(12).toString("hex")}`,
  );
  env.PGSSLMODE = config.sslmode;
  if (config.sslrootcert) env.PGSSLROOTCERT = config.sslrootcert;
  if (config.sslcert) env.PGSSLCERT = config.sslcert;
  if (config.sslkey) env.PGSSLKEY = config.sslkey;
  if (config.sslcrl) env.PGSSLCRL = config.sslcrl;
  if (config.applicationName) env.PGAPPNAME = config.applicationName;
  if (config.connectTimeout) env.PGCONNECT_TIMEOUT = String(config.connectTimeout);
  return env;
}

function resolvedAddresses(identity) {
  if (identity.host === "loopback") return new Set(["127.0.0.1", "::1"]);
  if (isIP(identity.host)) return new Set([identity.host]);
  return null;
}

async function endpointAddresses(identity) {
  const literal = resolvedAddresses(identity);
  if (literal) return literal;
  try {
    const records = await lookup(identity.host, { all: true, verbatim: true });
    return new Set(records.map((record) => record.address));
  } catch {
    return null;
  }
}

export function databaseIdentity(value) {
  const config = normalizeDatabaseUrl(value);
  return {
    host: canonicalHost(config.host),
    port: config.port,
    database: config.database,
  };
}

function asDatabaseIdentity(value) {
  return typeof value === "string" ? databaseIdentity(value) : value;
}

// Host, port and database only: changing the user does not make the destination
// different from the origin or from the active panel connection. Accepts either
// a parsed identity or a connection URL, so guards and fixtures can share it.
export function sameDatabase(left, right) {
  const a = asDatabaseIdentity(left);
  const b = asDatabaseIdentity(right);
  return (
    a.host === b.host &&
    a.port === b.port &&
    a.database.toLowerCase() === b.database.toLowerCase()
  );
}

// Compares the effective endpoint after resolving aliases. If a host cannot be
// resolved, the canonical textual comparison remains as the fallback; the actual
// connection is still attempted through the same normalized configuration.
export async function sameEffectiveDatabase(left, right) {
  const a = asDatabaseIdentity(left);
  const b = asDatabaseIdentity(right);
  if (a.port !== b.port) return false;
  if (a.database.toLowerCase() !== b.database.toLowerCase()) return false;
  const [leftAddresses, rightAddresses] = await Promise.all([
    endpointAddresses(a),
    endpointAddresses(b),
  ]);
  if (!leftAddresses || !rightAddresses) return a.host === b.host;
  for (const address of leftAddresses)
    if (rightAddresses.has(address)) return true;
  return false;
}
