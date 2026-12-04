import { randomBytes, createHash } from "node:crypto";
import { HttpError } from "../errors.mjs";
export const digest = (token) =>
  createHash("sha256")
    .update(String(token ?? ""))
    .digest("hex");
export const token = () => randomBytes(32).toString("base64url");
export const invalid = () =>
  Object.assign(new HttpError(401, "Credenciais ou solicitação inválidas."), {
    code: "AUTH_CREDENTIALS_INVALID",
  });
export function createChallenges(db) {
  const executor = (client) => client ?? db;
  return {
    async issue(user, purpose, payload = null, ttl = 5 * 60000, client = null) {
      const exec = executor(client);
      await exec.query(
        "DELETE FROM auth_challenges WHERE expires_at<$1 OR consumed=1",
        [Date.now()],
      );
      const value = token();
      // Conditional insert against the caller's auth_version: a revocation that
      // commits first makes the challenge impossible to emit.
      const { rowCount } = await exec.query(
        "INSERT INTO auth_challenges(hash,user_id,purpose,expires_at,auth_version,payload) SELECT $1,u.id,$2,$3,u.auth_version,$4 FROM users u WHERE u.id=$5 AND u.auth_version=$6",
        [
          digest(value),
          purpose,
          Date.now() + ttl,
          payload,
          user.id,
          user.auth_version,
        ],
      );
      if (!rowCount) throw invalid();
      return value;
    },
    async get(value, purpose, client = null) {
      if (typeof value !== "string" || value.length !== 43) throw invalid();
      const {
        rows: [row],
      } = await executor(client).query(
        "SELECT c.*,u.status,u.auth_version current_version FROM auth_challenges c JOIN users u ON u.id=c.user_id WHERE hash=$1",
        [digest(value)],
      );
      if (
        !row ||
        row.purpose !== purpose ||
        Number(row.expires_at) <= Date.now() ||
        row.consumed ||
        row.attempts >= 5 ||
        row.auth_version !== row.current_version ||
        row.status === "disabled"
      )
        throw invalid();
      return row;
    },
    // Conditional update is the only consumption gate: at most one caller wins.
    async consume(row, client = null) {
      const { rowCount } = await executor(client).query(
        "UPDATE auth_challenges SET consumed=1 WHERE hash=$1 AND consumed=0 AND expires_at>$2 AND attempts<5",
        [row.hash, Date.now()],
      );
      if (!rowCount) throw invalid();
    },
    async fail(row, client = null) {
      await executor(client).query(
        "UPDATE auth_challenges SET attempts=attempts+1 WHERE hash=$1",
        [row.hash],
      );
    },
  };
}
