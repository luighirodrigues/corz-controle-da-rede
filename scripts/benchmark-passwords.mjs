// Synthetic secrets only; benchmark on the actual host before selecting capacity.
import { performance } from "node:perf_hooks";
import { hashPassword, verifyPassword } from "../server/auth.mjs";
const samples = [];
for (let i = 0; i < 5; i++) {
  const start = performance.now();
  const hash = await hashPassword("synthetic benchmark password only 123");
  if (!(await verifyPassword("synthetic benchmark password only 123", hash)))
    throw new Error("Hash inválido.");
  samples.push(Math.round((performance.now() - start) / 2));
}
console.log(
  JSON.stringify({
    node: process.version,
    scrypt: { N: 32768, r: 8, p: 3 },
    maxConcurrent: 4,
    millisecondsPerOperation: samples,
    rssMiB: Math.round(process.memoryUsage().rss / 1024 / 1024),
  }),
);
