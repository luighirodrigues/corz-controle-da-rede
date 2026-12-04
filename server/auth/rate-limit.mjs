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
    db.query("DELETE FROM auth_limits WHERE expires_at<$1", [Date.now()]);
  return {
    async check(scope, subject, max = 5) {
      await clean();
      const {
        rows: [row],
      } = await db.query(
        "SELECT count,expires_at FROM auth_limits WHERE key=$1",
        [key(scope, subject)],
      );
      if (row && Number(row.count) >= max)
        throw new HttpError(429, "Muitas tentativas. Aguarde 15 minutos.");
    },
    async hit(scope, subject) {
      await clean();
      // Atomic upsert: concurrent failures add up instead of losing counts.
      const {
        rows: [row],
      } = await db.query(
        "INSERT INTO auth_limits(key,count,expires_at) VALUES($1,1,$2) ON CONFLICT(key) DO UPDATE SET count=auth_limits.count+1 RETURNING count",
        [key(scope, subject), Date.now() + ttl],
      );
      return Number(row.count);
    },
    async clear(scope, subject) {
      await db.query("DELETE FROM auth_limits WHERE key=$1", [
        key(scope, subject),
      ]);
    },
  };
}
