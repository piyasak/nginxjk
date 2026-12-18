import { defineConfig } from '@playwright/test'

// Browser tests run against a live console (make e2e starts PostgreSQL, proxy,
// controller with the built frontend and fixture backends).
export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  retries: 0,
  workers: 1,
  use: {
    baseURL: process.env.RUSTGATE_E2E_URL ?? 'http://127.0.0.1:8088',
    trace: 'off',
    screenshot: 'only-on-failure',
  },
  reporter: [['list']],
})
