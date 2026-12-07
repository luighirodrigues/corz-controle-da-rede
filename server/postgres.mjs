import pg from "pg";
import { pgConnectionConfig } from "./database-url.mjs";

const { Pool } = pg;

// The database module keeps the driver's default bigint parser. The repository
// converts bigint values at its own boundary before handing JSON to the panel.
export const USERNAME_UNIQUE_INDEX = "users_username_lower_key";

export function postgresFromPool(pool, { logger = console } = {}) {
  // An idle client can lose the server; pg emits "error" on the pool and would
  // crash the process without a listener.
  pool.on("error", () => logger?.error?.("Conexão ociosa do PostgreSQL foi encerrada."));
  let closing;
  const query = (text, params) => pool.query(text, params);
  const withSession = async (callback) => {
    const client = await pool.connect();
    let broken = false;
    const onError = () => {
      broken = true;
    };
    client.on("error", onError);
    const session = {
      query: (text, params) => client.query(text, params),
      transaction: async (txCallback) => {
        await client.query("BEGIN");
        try {
          const result = await txCallback(client);
          await client.query("COMMIT");
          return result;
        } catch (error) {
          try {
            await client.query("ROLLBACK");
          } catch {
            broken = true;
          }
          throw error;
        }
      },
      destroy: () => {
        broken = true;
      },
    };
    try {
      return await callback(session);
    } finally {
      client.off("error", onError);
      client.release(broken);
    }
  };
  const transaction = (callback) => withSession((session) => session.transaction(callback));
  const close = () => (closing ??= pool.end());
  return { query, transaction, withSession, close };
}

export function createPostgres({
  databaseUrl,
  plaintextHost,
  max = 10,
  connectionTimeoutMillis,
  idleTimeoutMillis = 30000,
  applicationName = "corz",
  options,
  logger = console,
} = {}) {
  // The pool uses the same normalized host/port/database/user/password/TLS as
  // pg_dump, pg_restore and psql; query-string overrides cannot redirect it.
  const config = pgConnectionConfig(databaseUrl, { applicationName, options, plaintextHost });
  const pool = new Pool({
    ...config,
    max,
    connectionTimeoutMillis:
      connectionTimeoutMillis ?? config.connectionTimeoutMillis ?? 5000,
    idleTimeoutMillis,
  });
  return postgresFromPool(pool, { logger });
}
