import { defineConfig } from "@playwright/test";

// The fixture is explicit: it must never fall back to the panel .env or to the
// panel database. Failing here is clearer than starting a fixture pointed at
// production configuration.
if (
  !process.env.SECURITY_TEST_DATABASE_URL &&
  !process.env.SECURITY_TEST_DATABASE_URL_FILE
)
  throw new Error(
    "Defina SECURITY_TEST_DATABASE_URL_FILE ou SECURITY_TEST_DATABASE_URL com um PostgreSQL descartável exclusivo do Playwright.",
  );

export default defineConfig({
  testDir: "./e2e",
  testMatch: "auth-security.spec.js",
  globalTeardown: "./e2e/security-fixture-teardown.mjs",
  workers: 1,
  timeout: 60000,
  use: {
    baseURL: "http://127.0.0.1:3187",
    viewport: { width: 1280, height: 900 },
  },
  webServer: {
    command: "node scripts/security-fixture-server.mjs",
    url: "http://127.0.0.1:3187/api/session",
    reuseExistingServer: false,
    timeout: 30000,
  },
});
