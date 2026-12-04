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
