import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { request as httpRequest } from 'node:http'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { expect, test } from '@playwright/test'
import { e2e } from '../playwright.config'
import { ADMIN, APPROVER, VIEWER, asUser, login, nav, waitForJob } from './helpers'

// One ordered journey through the P0 workflows on a fresh stack.
test.describe.configure({ mode: 'serial' })

const agentBin = resolve(import.meta.dirname, '../../target/debug/rustgate-agent')
let agent: ChildProcess | null = null
let agentDir = ''

test.afterAll(() => {
  agent?.kill()
  if (agentDir) rmSync(agentDir, { recursive: true, force: true })
})

// fetch() cannot set Host, so talk HTTP/1.1 to the proxy directly.
function proxyGet(host: string, path = '/'): Promise<{ status: number; body: string }> {
  const url = new URL(e2e.proxy)
  return new Promise((done) => {
    const req = httpRequest({ hostname: url.hostname, port: url.port, path, headers: { host } }, (res) => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', (c: string) => (body += c))
      res.on('end', () => done({ status: res.statusCode ?? 0, body }))
    })
    req.on('error', () => done({ status: 0, body: '' }))
    req.end()
  })
}

test('UI-01 bootstrap the first administrator, then the form disappears', async ({ page }) => {
  await page.goto('/')
  await expect(page).toHaveURL(/\/login/)
  await expect(page.getByTestId('demo-banner')).toBeHidden() // banner only after login, from the session profile
  await page.locator('input[name=username]').fill(ADMIN.username)
  await page.locator('input[name=display_name]').fill('E2E Admin')
  await page.locator('input[name=password]').fill(ADMIN.password)
  await page.getByTestId('bootstrap').click()
  await expect(page.getByTestId('logout')).toBeVisible()
  await expect(page.getByTestId('demo-banner')).toBeVisible()
  await page.getByTestId('logout').click()
  await expect(page.getByTestId('bootstrap')).toHaveCount(0)
})

test('UX-01 first-run guidance: checklist, network warning with a pre-filled approval, phone menu', async ({ page }) => {
  await login(page, ADMIN)
  // H2: a fresh install says what to do first, and an unpublished proxy is not shown as failing.
  await expect(page.getByTestId('first-run-progress')).toHaveText('0 of 5 done')
  await expect(page.getByTestId('proxy-awaiting')).toHaveText('waiting for first publish')

  // H1: the pool saves, and the page says at once that the gateway would refuse its target.
  await nav(page, 'Upstreams')
  await page.locator('input[name=pool_name]').fill('e2e-first')
  await page.locator('input[name=targets]').fill(e2e.backendA)
  await page.getByTestId('save-pool').click()
  await expect(page.getByTestId('network-warnings')).toContainText(e2e.backendA)
  await page.getByTestId('approve-networks').click()
  await expect(page).toHaveURL(/\/settings\?tab=gateway/)
  await expect(page.locator('textarea[name=approved_networks]')).toHaveValue(/127\.0\.0\.1\/32/)
  await expect(page.getByTestId('notice')).toContainText('Review, then Save')
  await page.getByTestId('save-networks').click()
  await expect(page.getByTestId('notice')).toContainText('Network settings saved')
  await nav(page, 'Upstreams')
  await expect(page.getByTestId('pools-table')).toContainText('e2e-first')
  await expect(page.getByTestId('network-warnings')).toHaveCount(0)
  await nav(page, 'Overview')
  await expect(page.getByTestId('first-run-progress')).toHaveText('2 of 5 done')

  // H3: on a phone the sidebar is a menu and pages use the full width.
  await page.setViewportSize({ width: 390, height: 844 })
  const navBar = page.getByRole('navigation', { name: 'Main' })
  await expect(navBar).toBeHidden()
  await page.getByTestId('menu-button').click()
  await navBar.getByRole('link', { name: 'Routes', exact: true }).click()
  await expect(page).toHaveURL(/\/routes$/)
  await expect(navBar).toBeHidden()
  const box = await page.getByTestId('save-route').boundingBox()
  expect(box && box.x + box.width).toBeLessThanOrEqual(390)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
})

test('AC-01 administrator creates users and approves loopback upstream networks', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Settings')
  for (const [u, role] of [
    [APPROVER, 'operator'],
    [VIEWER, 'viewer'],
  ] as const) {
    await page.locator('input[name=new_username]').fill(u.username)
    await page.locator('input[name=new_display_name]').fill(u.username)
    await page.locator('input[name=new_password]').fill(u.password)
    await page.locator('select[name=new_role]').selectOption(role)
    await page.getByRole('button', { name: 'Create user' }).click()
    await expect(page.getByTestId('notice')).toHaveText('User created.')
    await expect(page.getByTestId('users-table').locator('td .mono', { hasText: new RegExp(`^${u.username}$`) })).toBeVisible()
  }
  await page.getByTestId('tab-gateway').click()
  await page.locator('textarea[name=approved_networks]').fill('127.0.0.0/8')
  await page.getByTestId('save-networks').click()
  await expect(page.getByTestId('notice')).toContainText('Network settings saved')
})

test('AC-02 viewer sees health but no route editing or settings', async ({ browser }) => {
  const { ctx, page } = await asUser(browser, VIEWER)
  const navBar = page.getByRole('navigation', { name: 'Main' })
  await expect(navBar.getByRole('link', { name: 'Overview' })).toBeVisible()
  await expect(navBar.getByRole('link', { name: 'Routes' })).toHaveCount(0)
  await expect(navBar.getByRole('link', { name: 'Settings' })).toHaveCount(0)
  // The server enforces it too: the routes API refuses the viewer.
  const status = await page.evaluate(async () => (await fetch('/api/v1/routes')).status)
  expect(status).toBe(403)
  await ctx.close()
})

test('UI-02/PX-01 create pool and route, simulate, publish and serve real traffic', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Upstreams')
  await page.locator('input[name=pool_name]').fill('e2e-pool')
  await page.locator('input[name=targets]').fill(e2e.backendA)
  await page.getByTestId('save-pool').click()
  await expect(page.getByTestId('pools-table')).toContainText('e2e-pool')
  await page.getByTestId('pools-table').getByRole('row', { name: /e2e-pool/ }).getByRole('button', { name: 'Probe' }).click()
  await expect(page.getByTestId('probe-result')).toContainText(e2e.backendA)

  await nav(page, 'Routes')
  await page.locator('input[name=host]').fill('shop.e2e.test')
  await page.locator('select[name=pool_id]').selectOption({ label: 'e2e-pool' })
  await page.getByTestId('save-route').click()
  await expect(page.getByTestId('routes-table')).toContainText('shop.e2e.test')

  await page.locator('input[name=sim_host]').fill('shop.e2e.test')
  await page.locator('input[name=sim_path]').fill('/cart')
  await page.getByTestId('simulate').click()
  await expect(page.getByTestId('sim-result')).toContainText(e2e.backendA)

  expect((await proxyGet('shop.e2e.test')).status).not.toBe(200) // nothing is live before publish
  await page.getByTestId('create-revision').click()
  await expect(page.getByTestId('revision')).toContainText('valid')
  await expect(page.getByTestId('diff')).toContainText('shop.e2e.test')
  await page.getByTestId('propose-publish').click()
  await expect(page).toHaveURL(/\/changes\//)
  // Development gateway: no approval required, the requester executes.
  await page.getByTestId('execute').click()
  expect(await waitForJob(page)).toBe('succeeded')
  await expect.poll(async () => (await proxyGet('shop.e2e.test')).body, { timeout: 15_000 }).toContain('fixture backend a')
})

test('AP-01 production activation needs an independent approver bound to the digest', async ({ page, browser }) => {
  await login(page, ADMIN)
  await nav(page, 'Settings')
  await page.getByTestId('tab-gateway').click()
  await page.getByTestId('propose-activate').click()
  await expect(page).toHaveURL(/\/changes\//)
  const changeUrl = page.url()
  await expect(page.getByText('another eligible user must approve')).toBeVisible()
  await expect(page.getByTestId('execute')).toHaveCount(0)

  // An operator may approve route and service changes, but activation is a system change.
  const { ctx, page: operator } = await asUser(browser, APPROVER)
  await operator.goto(changeUrl)
  await expect(operator.getByRole('heading', { level: 1 })).toContainText('ctivat')
  await expect(operator.getByTestId('approve')).toHaveCount(0)
  await ctx.close()
  // Grant the second user administrator so an independent eligible approver exists.
  await nav(page, 'Settings')
  const row = page.getByTestId('users-table').getByRole('row', { name: /approver/ })
  await row.locator('select').first().selectOption('administrator')
  await row.getByRole('button', { name: 'Add' }).click()
  await expect(row).toContainText('administrator @ global')
  const second = await asUser(browser, APPROVER)
  await second.page.goto(changeUrl)
  await second.page.getByTestId('approve').click()
  await expect(second.page.getByTestId('approvals')).toContainText('valid until')
  await second.ctx.close()

  await page.goto(changeUrl)
  await page.getByTestId('execute').click()
  expect(await waitForJob(page)).toBe('succeeded')
  await nav(page, 'Settings')
  await page.getByTestId('tab-gateway').click()
  await expect(page.getByTestId('gateway-env')).toHaveText('production')
})

// WEB: the guided Websites flow for people who only know "this path goes to that server".
const SITE = 'site.wizard.test'

test('WEB-01 wizard: address, no HTTPS yet, two paths, go live through production approval, real traffic', async ({ page, browser }) => {
  await login(page, ADMIN)
  await nav(page, 'Websites')
  // Routes made on the Routes page show up as websites too.
  await expect(page.locator('[data-testid=site-card][data-host="shop.e2e.test"]').getByTestId('site-status')).toHaveText('Live')
  await page.getByTestId('add-site').click()
  await page.getByTestId('site-host').fill(`https://${SITE}/`) // pasted URLs are cleaned up
  await page.getByTestId('wizard-next').click()
  await page.getByTestId('https-none').check()
  await page.getByTestId('wizard-next').click()

  await expect(page.getByTestId('path-prefix')).toHaveValue('/')
  await page.getByTestId('server-url').fill(`http://${e2e.backendA}`)
  await page.getByTestId('add-path').click()
  await page.getByTestId('path-prefix').nth(1).fill('/api')
  await page.getByTestId('server-url').nth(1).fill(e2e.backendB)
  await page.getByTestId('path-box').nth(1).getByRole('checkbox', { name: /Remove the path/ }).check()
  // The map follows the form: visitors → domain → two paths → two servers.
  await expect(page.getByTestId('map-path')).toHaveCount(2)
  await expect(page.getByTestId('map-server')).toHaveCount(2)
  await expect(page.getByTestId('map-domain')).toContainText(SITE)
  await page.getByTestId('wizard-next').click()

  await expect(page.getByTestId('issue')).toHaveCount(0)
  await page.getByTestId('save-golive').click()
  // A production gateway: Go live sends the change for approval, it does not bypass it.
  const result = page.getByTestId('go-live-result')
  await expect(result).toContainText('Sent for approval')
  expect((await proxyGet(SITE)).status).not.toBe(200)
  await result.getByRole('link', { name: 'Open the change' }).click()
  await expect(page).toHaveURL(/\/changes\//)
  const changeUrl = page.url()
  await expect(page.getByTestId('execute')).toHaveCount(0)

  const second = await asUser(browser, APPROVER)
  await second.page.goto(changeUrl)
  await second.page.getByTestId('approve').click()
  await expect(second.page.getByTestId('approvals')).toContainText('valid until')
  await second.ctx.close()

  await page.goto(changeUrl)
  await page.getByTestId('execute').click()
  expect(await waitForJob(page)).toBe('succeeded')
  await expect.poll(async () => (await proxyGet(SITE, '/')).body, { timeout: 15_000 }).toContain('fixture backend a')
  expect((await proxyGet(SITE, '/api/')).body).toContain('fixture backend b') // /api is removed before forwarding
  await nav(page, 'Websites')
  await expect(page.locator(`[data-testid=site-card][data-host="${SITE}"]`).getByTestId('site-status')).toHaveText('Live')
})

test('WEB-02 map editor: drag a server onto a path, move one, upload HTTPS, go live with approval', async ({ page, browser }) => {
  await login(page, ADMIN)
  await nav(page, 'Websites')
  await page.locator(`[data-testid=site-card][data-host="${SITE}"]`).getByTestId('edit-site').click()
  await expect(page.getByTestId('site-editor')).toBeVisible()
  const paths = page.getByTestId('map-path')
  await expect(paths).toHaveCount(2)

  // Drag "new server" from the palette onto the /api path and type where it is.
  await page.getByTestId('palette-server').dragTo(paths.nth(1))
  await expect(page.getByTestId('map-server')).toHaveCount(3)
  await page.getByTestId('inspector-server').fill(e2e.backendA)
  await expect(page.getByTestId('unsaved')).toBeVisible()
  // Move backend B from /api to /: /api is then served by backend A only.
  await page.getByTestId('map-server').filter({ hasText: e2e.backendB }).dragTo(paths.nth(0))
  await expect(page.getByTestId('map-server')).toHaveCount(3)

  // HTTPS by upload, then HTTP visitors are sent to HTTPS.
  const dir = mkdtempSync(join(tmpdir(), 'rustgate-e2e-cert-'))
  try {
    const gen = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '90',
      '-subj', `/CN=${SITE}`, '-addext', `subjectAltName=DNS:${SITE}`, '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { encoding: 'utf8' })
    expect(gen.status, gen.stderr).toBe(0)
    await page.getByTestId('map-domain').click()
    await page.getByTestId('https-upload').check()
    await page.getByTestId('cert-file').setInputFiles(join(dir, 'cert.pem'))
    await page.getByTestId('key-file').setInputFiles(join(dir, 'key.pem'))
    await page.getByTestId('cert-upload').click()
    await expect(page.getByTestId('https-done')).toBeVisible()
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  await page.getByTestId('https-only').check()
  await expect(page.getByTestId('issue')).toHaveCount(0)

  await page.getByTestId('save-golive').click()
  const result = page.getByTestId('go-live-result')
  await expect(result).toContainText('Sent for approval')
  await result.getByRole('link', { name: 'Open the change' }).click()
  await expect(page).toHaveURL(/\/changes\//)
  const changeUrl = page.url()
  const second = await asUser(browser, APPROVER)
  await second.page.goto(changeUrl)
  await second.page.getByTestId('approve').click()
  await expect(second.page.getByTestId('approvals')).toContainText('valid until')
  await second.ctx.close()
  await page.goto(changeUrl)
  await page.getByTestId('execute').click()
  expect(await waitForJob(page)).toBe('succeeded')
  await expect.poll(async () => (await proxyGet(SITE, '/')).status, { timeout: 15_000 }).toBe(308)
})

test('WEB-03 Thai and English switch for the website screens', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Websites')
  await page.getByTestId('lang-switch').click()
  await expect(page.getByTestId('add-site')).toContainText('เพิ่มเว็บไซต์')
  await expect(page.getByRole('navigation', { name: 'Main' })).toContainText('เว็บไซต์')
  await page.getByTestId('add-site').click()
  await expect(page.getByTestId('site-wizard')).toHaveAttribute('lang', 'th')
  await expect(page.getByTestId('wizard-next')).toHaveText('ถัดไป')
  await page.getByTestId('lang-switch').click()
  await expect(page.getByTestId('site-wizard')).toHaveAttribute('lang', 'en')
  await expect(page.getByTestId('wizard-next')).toHaveText('Next')
})

test('SW-01 enroll a fixture agent over mTLS, see simulated inventory and scale with approval', async ({ page, browser }) => {
  await login(page, ADMIN)
  await nav(page, 'Swarm')
  await page.locator('input[name=cluster_name]').fill('e2e-swarm')
  await page.locator('select[name=cluster_env]').selectOption('production')
  await expect(page.locator('input[name=simulated]')).toBeChecked()
  await page.getByTestId('register-cluster').click()
  await page.getByTestId('cluster-select').selectOption({ label: 'e2e-swarm (production)' })
  await page.getByRole('button', { name: 'Agents & enrollment' }).click()
  await page.getByTestId('create-token').click()
  const token = (await page.getByTestId('token').locator('.mono').textContent())!.trim()
  const ca = await page.getByTestId('token').locator('textarea').inputValue()
  expect(token).toMatch(/^rge_/)

  agentDir = mkdtempSync(join(tmpdir(), 'rustgate-e2e-agent-'))
  writeFileSync(join(agentDir, 'token'), token, { mode: 0o600 })
  writeFileSync(join(agentDir, 'ca.pem'), ca)
  const common = ['--controller', e2e.agent, '--state-dir', join(agentDir, 'state')]
  const enroll = spawnSync(agentBin, [...common, 'enroll', '--token-file', join(agentDir, 'token'), '--ca-file', join(agentDir, 'ca.pem'), '--name', 'e2e-agent'], { encoding: 'utf8' })
  expect(enroll.status, enroll.stderr).toBe(0)
  // The token is single use.
  const again = spawnSync(agentBin, ['--controller', e2e.agent, '--state-dir', join(agentDir, 'state2'), 'enroll', '--token-file', join(agentDir, 'token'), '--ca-file', join(agentDir, 'ca.pem'), '--name', 'dup'], { encoding: 'utf8' })
  expect(again.status).not.toBe(0)
  agent = spawn(agentBin, [...common, 'run', '--fixture', 'demo', '--inventory-secs', '2', '--poll-secs', '1'], { stdio: 'ignore', env: { ...process.env, RUST_LOG: 'warn' } })

  await page.getByRole('button', { name: 'Services' }).click()
  await expect(page.getByTestId('services-table')).toContainText('demo_web', { timeout: 20_000 })
  await expect(page.getByTestId('services-table')).toContainText('simulated')
  await page.getByTestId('services-table').getByRole('row', { name: /demo_web/ }).click()
  // SW-02: a draft route from the selected service and port.
  await page.locator('input[name=route_host]').fill('svc.e2e.test')
  await page.locator('input[name=route_port]').fill('8080')
  await page.getByTestId('route-service').getByRole('button', { name: 'Create draft route' }).click()
  await expect(page.getByTestId('notice')).toContainText('svc.e2e.test')
  await page.getByTestId('replicas').fill('3')
  await page.getByTestId('propose-scale').click()
  await expect(page).toHaveURL(/\/changes\//)
  const changeUrl = page.url()

  const { ctx, page: approver } = await asUser(browser, APPROVER)
  await approver.goto(changeUrl)
  await approver.getByTestId('approve').click()
  await expect(approver.getByTestId('approvals')).toContainText('valid until')
  await ctx.close()

  await page.goto(changeUrl)
  await page.getByTestId('execute').click()
  expect(await waitForJob(page)).toBe('succeeded')
})

test('SOC-01 simulated events raise alerts that are acknowledged and worked as an incident', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Security')
  await page.getByTestId('demo-events').click()
  const firstAlert = page.getByTestId('alerts-table').locator('tbody tr.clickable').first()
  await expect(firstAlert).toBeVisible({ timeout: 20_000 })
  await expect(firstAlert).toContainText('simulated')
  await firstAlert.click()
  await page.getByTestId('ack').click()
  await expect(page.getByTestId('alert-detail').locator('button', { hasText: 'Acknowledge' })).toHaveCount(0)
  await page.getByTestId('open-incident').click()
  await expect(page).toHaveURL(/\/incidents\//)
  await expect(page.getByTestId('incident-state')).toHaveText('new')

  await page.getByTestId('to-triaged').click()
  await expect(page.getByTestId('incident-state')).toHaveText('triaged')
  await page.getByTestId('to-investigating').click()
  await expect(page.getByTestId('incident-state')).toHaveText('investigating')
  await page.getByTestId('to-resolved').click()
  await expect(page.getByRole('alert')).toContainText('reason is required')
  await page.locator('input[name=reason]').fill('Simulated activity confirmed in demo')
  await page.getByTestId('to-resolved').click()
  await expect(page.getByTestId('incident-state')).toHaveText('resolved')
  await page.locator('textarea[name=note]').fill('token=supersecretvalue123 seen in log')
  await page.getByRole('button', { name: 'Add note' }).click()
  const history = page.getByTestId('incident-history')
  await expect(history).toContainText('investigating → resolved')
  await expect(history).not.toContainText('supersecretvalue123')
  // SOC-06: the resolved incident feeds time to resolution.
  await nav(page, 'Security')
  await expect(page.getByTestId('ttr')).toContainText('1 resolved')
})

test('IM-01 import an nginx file: in-to-out map, SSL, other settings, create drafts', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Import nginx')
  const conf = [
    `upstream shop_api { server ${e2e.backendA}; server ${e2e.backendB} backup; }`,
    'server { listen 80; server_name shop.import.test; return 301 https://$host$request_uri; }',
    'server {',
    '  listen 443 ssl; server_name shop.import.test;',
    '  ssl_certificate /etc/ssl/shop.pem; ssl_certificate_key /etc/ssl/shop.key; ssl_protocols TLSv1.2 TLSv1.3;',
    '  location / { proxy_pass http://shop_api; add_header X-Frame-Options DENY; }',
    `  location /static/ { proxy_pass http://${e2e.backendB}/; }`,
    '  location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; }',
    '}',
  ].join('\n')
  await page.getByTestId('import-file').setInputFiles({ name: 'shop.conf', mimeType: 'text/plain', buffer: Buffer.from(conf) })
  await expect(page.getByTestId('import-text')).toHaveValue(/shop_api/)
  await page.getByTestId('analyze').click()
  await expect(page.getByTestId('import-summary')).toContainText('Routes found3')
  const rows = page.getByTestId('map-row')
  await expect(rows).toHaveCount(3)
  // in → route → out, with the redirect folded into Force HTTPS and the backup target left out
  await expect(rows.nth(0)).toContainText('location /')
  await expect(rows.nth(0)).toContainText('shop.import.test/')
  await expect(rows.nth(0)).toContainText('Force HTTPS')
  await expect(rows.nth(0)).toContainText('certificate needed')
  await expect(rows.nth(0)).toContainText(e2e.backendA)
  await expect(rows.nth(0)).not.toContainText(e2e.backendB)
  await expect(rows.nth(1)).toContainText('strip prefix')
  await expect(rows.nth(2)).toContainText("Can't import")
  await expect(rows.nth(2).locator('input[type=checkbox]')).toBeDisabled()
  await expect(page.getByText('HTTP → HTTPS redirect')).toBeVisible()

  await page.getByTestId('tab-tls').click()
  await expect(page.getByTestId('tls-table')).toContainText('/etc/ssl/shop.pem')
  await expect(page.getByTestId('tls-table')).toContainText('Upload needed')
  await page.getByTestId('tab-other').click()
  await expect(page.getByTestId('other-table')).toContainText('add_header')
  await expect(page.getByTestId('other-table')).toContainText('Not migrated')

  await page.getByTestId('tab-create').click()
  await page.getByTestId('apply-import').click()
  await expect(page.getByTestId('notice')).toContainText('Created 2 route draft(s)')
  // the same rows now conflict with the drafts just created
  await expect(page.getByTestId('map-row').nth(0)).toContainText('already exists')

  await nav(page, 'Routes')
  await expect(page.getByTestId('routes-table')).toContainText('shop.import.test')
  await expect(page.getByTestId('routes-table')).toContainText('/static')
})

test('AU-01 audit log records allowed and denied actions', async ({ page }) => {
  await login(page, ADMIN)
  await nav(page, 'Settings')
  await page.getByTestId('tab-audit').click()
  const audit = page.getByTestId('audit-table')
  await expect(audit).toContainText('changes.execute')
  await expect(audit).toContainText('denied')
})
