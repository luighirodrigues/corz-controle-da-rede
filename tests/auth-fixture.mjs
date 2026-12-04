import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { generate } from "otplib";
import { createTestDatabase } from "./postgres-fixture.mjs";
import { createApp } from "../server/app.mjs";
export const origin = "http://localhost:3080",
  password = "unique fixture password 4291";
// Auth tests run against a real PostgreSQL schema. DNS handlers belong to the
// next port wave; their read-only surfaces are stubbed so auth flows can be
// exercised before that integration lands.
const resolverSurface = {
  clients: () => [],
  overview: () => ({ totals: {}, series: [], topDomains: [], topBlocked: [] }),
  insights: () => ({}),
  latency: () => ({}),
  clientActivity: () => ({}),
  clientDay: () => ({}),
  hiddenDomains: () => [],
  domains: () => ({ items: [], total: 0 }),
  siteClients: () => ({ items: [], totals: {}, domain: "" }),
  getState: () => null,
  setHiddenDomains: (items) => items,
  setClientAlias: () => ({}),
  audit: () => [],
};
export async function fixture(t) {
  const database = await createTestDatabase();
  const db = { ...database, ...resolverSurface };
  const config = {
    nodeEnv: "test",
    appOrigin: origin,
    cookieSecure: false,
    mfaKey: randomBytes(32).toString("base64"),
    setupToken: "fixture-setup-token-long-enough",
    retentionDays: 90,
  };
  const app = createApp({
    config,
    db,
    resolver: {
      status: async () => ({ version: "test", protection_enabled: true }),
    },
    sync: { status: () => ({}), run: async () => {} },
    blocks: { list: async () => ({ items: [] }) },
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  let cookie = "",
    csrf = "";
  const request = async (path, body, method = body ? "POST" : "GET") => {
    const res = await fetch(
      `http://127.0.0.1:${server.address().port}/api${path}`,
      {
        method,
        headers: {
          origin,
          cookie,
          "content-type": "application/json",
          "x-csrf-token": csrf,
        },
        body: body ? JSON.stringify(body) : undefined,
      },
    );
    if (res.headers.get("set-cookie"))
      cookie = res.headers.get("set-cookie").split(";")[0];
    const data = await res.json();
    if (data.csrfToken) csrf = data.csrfToken;
    return { status: res.status, data, headers: res.headers };
  };
  t.after(async () => {
    await new Promise((r) => server.close(r));
    await database.close();
  });
  return { db: database, config, request, server };
}
export async function activate(request) {
  const setup = await request("/setup", {
    name: "Fixture Admin",
    username: "admin",
    password,
    token: "fixture-setup-token-long-enough",
  });
  assert.equal(setup.status, 200);
  assert.equal(setup.data.user.mfaEnabled, false);
  const enrollment = await request("/auth/mfa/enable", { password });
  assert.equal(enrollment.status, 200);
  const enrolled = await request("/auth/mfa/confirm", {
    challengeToken: enrollment.data.challengeToken,
    code: await generate({ secret: enrollment.data.secret }),
  });
  assert.equal(enrolled.status, 200);
  assert.equal(enrolled.data.user.role, "admin");
  assert.equal(enrolled.data.recoveryCodes.length, 10);
  return { ...enrolled.data, secret: enrollment.data.secret };
}
