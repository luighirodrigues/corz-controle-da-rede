import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./e2e",
  testMatch: "auth-security.spec.js",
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
