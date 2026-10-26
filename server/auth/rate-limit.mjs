import { HttpError } from "../errors.mjs";
import { digest } from "./challenges.mjs";
import { setTimeout as wait } from "node:timers/promises";
export const failureDelayMs = (count) =>
  Math.min(1000, 100 * 2 ** Math.min(4, Math.max(0, count - 1)));
export const delayFailure = (count, sleep = wait) =>
  sleep(failureDelayMs(count));
export function createLimits(db) {
  const ttl = 15 * 60000;
  const key = (scope, subject) => digest(`${scope}:${subject}`);
  const clean = () =>
    db.sql
      .prepare("DELETE FROM auth_limits WHERE expires_at<?")
      .run(Date.now());
  return {
    check(scope, subject, max = 5) {
      clean();
      const row = db.sql
        .prepare("SELECT count,expires_at FROM auth_limits WHERE key=?")
        .get(key(scope, subject));
      if (row?.count >= max)
        throw new HttpError(429, "Muitas tentativas. Aguarde 15 minutos.");
    },
    hit(scope, subject) {
      clean();
      return db.sql
        .prepare(
          "INSERT INTO auth_limits VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=count+1 RETURNING count",
        )
        .get(key(scope, subject), Date.now() + ttl).count;
    },
    clear(scope, subject) {
      db.sql
        .prepare("DELETE FROM auth_limits WHERE key=?")
        .run(key(scope, subject));
    },
  };
}
