import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ImportView from '../../src/views/ImportView.vue'
import { session } from '../../src/session'

const setting = (directive: string, value: string, effect: string, message: string, line = 9) => ({ directive, value, line, effect, message })

function mapping(over: Record<string, unknown>) {
  return {
    key: 'k', server_line: 5, line: 9, status: 'ready', blockers: [], warnings: [], settings: [], tls: null,
    inbound: { scheme: 'http', ports: [80], server_name: 'a.example.test', location: '/', match_kind: 'prefix' },
    route: { host: 'a.example.test', prefix: '/', strip_prefix: false, websocket: false, force_https: false, pool: 'web', policy: null },
    outbound: { proxy_pass: 'http://10.0.0.5:8080', scheme: 'http', upstream: null, targets: ['10.0.0.5:8080'], path: null },
    ...over,
  }
}

const plan = {
  digest: 'd'.repeat(64),
  summary: { servers: 2, mappings: 3, ready: 1, attention: 1, blocked: 1, pools: 2, policies: 0, https_mappings: 1, not_migrated: 2 },
  pools: [
    { name: 'web', source: 'proxy_pass', line: 9, targets: ['10.0.0.5:8080'], tls: false, tls_server_name: null, connect_ms: 3000, response_header_ms: 30000, upgrade_idle_ms: 300000, max_body_bytes: null, settings: [], used_by: ['k1'] },
    { name: 'api_backend', source: 'upstream api_backend', line: 2, targets: ['10.0.1.1:80'], tls: false, tls_server_name: null, connect_ms: 3000, response_header_ms: 30000, upgrade_idle_ms: 300000, max_body_bytes: null, settings: [], used_by: ['k2'] },
  ],
  policies: [],
  global: [setting('include', '/etc/nginx/conf.d/<script>alert(1)</script>.conf', 'not_migrated', 'Included files are not read', 1)],
  servers: [
    { line: 3, names: ['a.example.test'], listen: [{ raw: '80', port: 80, ssl: false }], role: 'redirect', settings: [], mappings: [] },
    {
      line: 5, names: ['a.example.test'], listen: [{ raw: '443 ssl', port: 443, ssl: true }], role: 'proxy', settings: [],
      mappings: [
        mapping({
          key: 'k1', status: 'attention', warnings: ['No certificate for a.example.test yet'],
          inbound: { scheme: 'https', ports: [443], server_name: 'a.example.test', location: '/', match_kind: 'prefix' },
          route: { host: 'a.example.test', prefix: '/', strip_prefix: false, websocket: false, force_https: true, pool: 'web', policy: null },
          tls: { certificate_path: '/etc/ssl/a.pem', key_path: '/etc/ssl/a.key', protocols: ['TLSv1.2'], certificate_id: null, certificate_name: null },
          settings: [setting('add_header', 'X-Frame-Options DENY', 'not_migrated', 'Response headers are not added by RustGate')],
        }),
        mapping({
          key: 'k2', line: 12,
          inbound: { scheme: 'https', ports: [443], server_name: 'a.example.test', location: '/api/', match_kind: 'prefix' },
          route: { host: 'a.example.test', prefix: '/api', strip_prefix: true, websocket: true, force_https: true, pool: 'api_backend', policy: null },
          outbound: { proxy_pass: 'http://api_backend/', scheme: 'http', upstream: 'api_backend', targets: ['10.0.1.1:80'], path: '/' },
          tls: { certificate_path: '/etc/ssl/a.pem', key_path: '/etc/ssl/a.key', protocols: [], certificate_id: 'c1', certificate_name: 'a-cert' },
        }),
        mapping({ key: 'k3', line: 15, status: 'blocked', blockers: ['Regular-expression locations can\'t be imported'], outbound: null, route: { host: 'a.example.test', prefix: null, strip_prefix: false, websocket: false, force_https: false, pool: null, policy: null }, inbound: { scheme: 'https', ports: [443], server_name: 'a.example.test', location: '~ \\.php$', match_kind: 'regex' } }),
      ],
    },
  ],
}

async function render() {
  session.me = { user_id: 'u', username: 'x', display_name: 'x', permissions: ['save_route_draft', 'view_routes'], profile: 'production', csrf_token: 't', grants: [] }
  const calls: { url: string; body: Record<string, unknown> }[] = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, body: JSON.parse(String(init?.body ?? '{}')) })
    const res = url.endsWith('/apply') ? { digest: plan.digest, routes: [{ id: 'r', key: 'k1', host: 'a.example.test', prefix: '/' }], pools: [{ id: 'p', name: 'web' }], policies: [] } : plan
    return new Response(JSON.stringify(res), { status: url.endsWith('/apply') ? 201 : 200 })
  }))
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/import', component: ImportView }, { path: '/:p(.*)*', component: ImportView }] })
  await router.push('/import')
  const w = mount(ImportView, { global: { plugins: [router] }, attachTo: document.body })
  await w.find('[data-testid=import-text]').setValue('server { listen 80; }')
  await w.find('[data-testid=analyze]').trigger('click')
  await flushPromises()
  return { w, calls }
}

afterEach(() => {
  vi.unstubAllGlobals()
  session.me = null
  document.body.innerHTML = ''
})

describe('ImportView', () => {
  it('maps each location from inbound to outbound with its status', async () => {
    const { w, calls } = await render()
    expect(calls[0]!.url).toBe('/api/v1/imports/nginx/analyze')
    expect(calls[0]!.body).toEqual({ config: 'server { listen 80; }' })
    const rows = w.findAll('[data-testid=map-row]')
    expect(rows).toHaveLength(3)
    const api = rows[1]!.text()
    expect(api).toContain('location /api/')
    expect(api).toContain('a.example.test/api')
    expect(api).toContain('strip prefix')
    expect(api).toContain('WebSocket')
    expect(api).toContain('TLS: a-cert')
    expect(api).toContain('upstream api_backend')
    expect(api).toContain('10.0.1.1:80')
    expect(rows[0]!.text()).toContain('certificate needed')
    expect(rows[0]!.text()).toContain('No certificate for a.example.test yet')
    // blocked rows can't be selected and say why
    expect(rows[2]!.find('input[type=checkbox]').attributes('disabled')).toBeDefined()
    expect(rows[2]!.text()).toContain('Regular-expression')
    expect(w.text()).toContain('becomes Force HTTPS')
  })

  it('creates only selected, importable rows against the reviewed digest', async () => {
    const { w, calls } = await render()
    // untick k2
    await w.findAll('[data-testid=map-row]')[1]!.find('input[type=checkbox]').setValue(false)
    await w.find('[data-testid=apply-import]').trigger('click')
    await flushPromises()
    const apply = calls.find((c) => c.url.endsWith('/apply'))!
    expect(apply.body).toEqual({ config: 'server { listen 80; }', digest: plan.digest, mappings: ['k1'] })
    expect(w.find('[data-testid=notice]').text()).toContain('Created 1 route draft(s)')
  })

  it('refuses to apply after the text changes until it is analysed again', async () => {
    const { w } = await render()
    await w.find('[data-testid=import-text]').setValue('server { listen 81; }')
    expect(w.find('[data-testid=apply-import]').attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('analyze again')
  })

  it('shows SSL and other settings, treating imported text as data', async () => {
    const { w } = await render()
    await w.find('[data-testid=tab-tls]').trigger('click')
    const tls = w.find('[data-testid=tls-table]').text()
    expect(tls).toContain('/etc/ssl/a.pem')
    expect(tls).toContain('Upload needed')
    expect(tls).toContain('a-cert')
    await w.find('[data-testid=tab-other]').trigger('click')
    const other = w.find('[data-testid=other-table]')
    expect(other.text()).toContain('add_header')
    expect(other.text()).toContain('Not migrated')
    expect(other.text()).toContain('<script>alert(1)</script>')
    expect(document.querySelectorAll('script')).toHaveLength(0)
  })
})
