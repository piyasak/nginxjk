import { expect, type Browser, type Page } from '@playwright/test'

export const ADMIN = { username: 'admin', password: 'e2e-admin-password-1' }
export const APPROVER = { username: 'approver', password: 'e2e-approver-password-1' }
export const VIEWER = { username: 'viewer', password: 'e2e-viewer-password-1' }

export async function login(page: Page, user: { username: string; password: string }) {
  await page.goto('/login')
  await page.locator('input[name=username]').fill(user.username)
  await page.locator('input[name=password]').fill(user.password)
  await page.getByTestId('login').click()
  await expect(page.getByTestId('logout')).toBeVisible()
}

export async function asUser(browser: Browser, user: { username: string; password: string }) {
  const ctx = await browser.newContext()
  const page = await ctx.newPage()
  await login(page, user)
  return { ctx, page }
}

export async function nav(page: Page, label: string) {
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: label, exact: true }).click()
}

/// Wait for the change page's job to reach a terminal state and return it.
export async function waitForJob(page: Page): Promise<string> {
  const badge = page.getByTestId('job').locator('h2 .badge')
  await expect(badge).toHaveText(/succeeded|failed/, { timeout: 45_000 })
  return (await badge.textContent()) ?? ''
}
