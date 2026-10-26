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
  return {
    issue(user, purpose, payload = null, ttl = 5 * 60000) {
      db.sql
        .prepare("DELETE FROM auth_challenges WHERE expires_at<? OR consumed=1")
        .run(Date.now());
      const value = token();
      db.sql
        .prepare(
          "INSERT INTO auth_challenges(hash,user_id,purpose,expires_at,auth_version,payload) VALUES(?,?,?,?,?,?)",
        )
        .run(
          digest(value),
          user.id,
          purpose,
          Date.now() + ttl,
          user.auth_version,
          payload,
        );
      return value;
    },
    get(value, purpose) {
      if (typeof value !== "string" || value.length !== 43) throw invalid();
      const row = db.sql
        .prepare(
          "SELECT c.*,u.status,u.auth_version current_version FROM auth_challenges c JOIN users u ON u.id=c.user_id WHERE hash=?",
        )
        .get(digest(value));
      if (
        !row ||
        row.purpose !== purpose ||
        row.expires_at <= Date.now() ||
        row.consumed ||
        row.attempts >= 5 ||
        row.auth_version !== row.current_version ||
        row.status === "disabled"
      )
        throw invalid();
      return row;
    },
    consume(row) {
      if (
        !db.sql
          .prepare(
            "UPDATE auth_challenges SET consumed=1 WHERE hash=? AND consumed=0 AND expires_at>? AND attempts<5",
          )
          .run(row.hash, Date.now()).changes
      )
        throw invalid();
    },
    fail(row) {
      db.sql
        .prepare("UPDATE auth_challenges SET attempts=attempts+1 WHERE hash=?")
        .run(row.hash);
    },
  };
}
