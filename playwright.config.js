import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 90000,
  expect: { timeout: 12000 },
  workers: 1,
  outputDir: 'artifacts/playwright',
  reporter: 'list',
  use: { baseURL: process.env.E2E_BASE_URL || 'http://localhost:3080', actionTimeout: 12000, trace: 'off', screenshot: 'only-on-failure' },
  projects: [
    { name: 'desktop', use: { viewport: { width: 1440, height: 1000 } } },
    { name: 'mobile', use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
  ],
});
