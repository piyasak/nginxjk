import { defineConfig } from '@playwright/test'

// Browser tests drive a real local stack: disposable PostgreSQL, Pingora proxy, controller
// (demo profile, built console) and fixture backends, started by scripts/local-stack.sh on
// ports that do not clash with `make dev`. Nothing external is contacted.
const port = (name: string, fallback: number) => Number(process.env[name] ?? fallback)
const console = `127.0.0.1:${port('E2E_CONSOLE_PORT', 28088)}`
export const e2e = {
  console: `http://${console}`,
  agent: `https://127.0.0.1:${port('E2E_AGENT_PORT', 28443)}`,
  proxy: `http://127.0.0.1:${port('E2E_PROXY_PORT', 28080)}`,
  backendA: `127.0.0.1:${port('E2E_BACKEND_A', 28081)}`,
  backendB: `127.0.0.1:${port('E2E_BACKEND_B', 28082)}`,
}

export default defineConfig({
  testDir: './e2e',
  timeout: 90_000,
  retries: 0,
  workers: 1,
  fullyParallel: false,
  use: {
    baseURL: process.env.RUSTGATE_E2E_URL ?? e2e.console,
    trace: 'off',
    screenshot: 'only-on-failure',
  },
  reporter: [['list']],
  webServer: process.env.RUSTGATE_E2E_URL
    ? undefined
    : {
        command: '../scripts/local-stack.sh --fresh --profile demo',
        url: `${e2e.console}/readyz`,
        timeout: 120_000,
        reuseExistingServer: false,
        stdout: 'ignore',
        stderr: 'pipe',
        env: {
          RUSTGATE_STACK_DIR: '../.data/e2e',
          RUSTGATE_STACK_DB: 'rustgate_e2e',
          RUSTGATE_STACK_CONSOLE: console,
          RUSTGATE_STACK_AGENT: e2e.agent.replace('https://', ''),
          RUSTGATE_STACK_PROXY_HTTP: e2e.proxy.replace('http://', ''),
          RUSTGATE_STACK_PROXY_ADMIN: `127.0.0.1:${port('E2E_PROXY_ADMIN_PORT', 29180)}`,
          RUSTGATE_STACK_BACKEND_A: e2e.backendA.split(':')[1]!,
          RUSTGATE_STACK_BACKEND_B: e2e.backendB.split(':')[1]!,
          RUST_LOG: 'warn',
        },
      },
})
