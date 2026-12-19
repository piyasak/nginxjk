import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import HttpsChooser from '../../src/components/HttpsChooser.vue'
import SiteMap from '../../src/components/SiteMap.vue'
import { issueKeys, issueText, lang, messageKeys, setLang, t } from '../../src/i18n'
import {
  blockedFromIssues,
  draftFromSite,
  emptyDraft,
  goLive,
  layoutMap,
  moveServer,
  newPath,
  newServer,
  sanCovers,
  serverForField,
  toInput,
  type SiteDraft,
} from '../../src/sites'

afterEach(() => {
  vi.unstubAllGlobals()
  setLang('en')
})

function draft(): SiteDraft {
  const d = emptyDraft()
  d.host = 'Shop.Example.com'
  d.paths = [newPath('/'), newPath('/api')]
  d.paths[0]!.servers = [newServer('http://10.0.0.5:8080'), newServer('  '), newServer('10.0.0.6:8080')]
  d.paths[1]!.servers = [newServer('https://api.internal')]
  return d
}

describe('WS-03 i18n', () => {
  it('has every English UI and issue key in Thai too', () => {
    expect(messageKeys('th').sort()).toEqual(messageKeys('en').sort())
    expect(issueKeys('th').sort()).toEqual(issueKeys('en').sort())
  })

  it('switches language, fills parameters and falls back to the server message', () => {
    setLang('th')
    expect(lang.value).toBe('th')
    expect(t('golive.button')).toBe('เปิดใช้งานจริง')
    expect(issueText({ code: 'prefix_duplicate', message: 'x', params: { prefix: '/api' } })).toBe('พาธ /api ถูกใช้ไปแล้ว')
    expect(issueText({ code: 'brand_new_code', message: 'Server says so' })).toBe('Server says so')
    setLang('en')
    expect(t('wizard.step', { n: 2 })).toBe('Step 2 of 4')
    expect(localStorage.getItem('rustgate.lang')).toBe('en')
  })
})

describe('WS-03 site model', () => {
  it('builds the API input without empty server boxes', () => {
    const d = draft()
    d.httpsMode = 'none'
    d.certificateId = 'c1'
    const input = toInput(d, 'gw')
    expect(input.certificate_id).toBeNull()
    expect(input.https_only).toBe(false)
    expect(input.paths[0]!.servers).toEqual(['http://10.0.0.5:8080', '10.0.0.6:8080'])
    expect(input.original_host).toBeNull()
    d.httpsMode = 'existing'
    expect(toInput(d).https_only).toBe(true)
  })

  it('maps issue fields to the right server box even with empty boxes', () => {
    const d = draft()
    // server index 1 among non-empty boxes of path 0 is 10.0.0.6
    expect(serverForField(d, 'paths[0].servers[1]')?.url).toBe('10.0.0.6:8080')
    const blocked = blockedFromIssues(d, [
      { code: 'server_needs_approval', severity: 'warning', field: 'paths[0].servers[1]', message: '', params: {} },
      { code: 'prefix_invalid', severity: 'error', field: 'paths[1].prefix', message: '', params: {} },
    ])
    expect(blocked).toEqual([d.paths[0]!.servers[2]!.key])
  })

  it('keeps renames and Swarm pools when editing a saved site', () => {
    const d = draftFromSite({
      gateway_id: 'g', host: 'a.example.com', status: 'live', https_only: true, digest: 'd1',
      certificate: { id: 'c', name: 'a', source: 'acme', sans: ['a.example.com'], not_after: '2030-01-01T00:00:00Z', covers_host: true },
      paths: [{ route_id: 'r1', prefix: '/', pool_id: 'p1', pool_name: 'svc', pool_kind: 'swarm', servers: [], strip_prefix: false, websocket: true, enabled: true, network_warnings: [] }],
    })
    d.host = 'b.example.com'
    const input = toInput(d)
    expect(input.original_host).toBe('a.example.com')
    expect(input.base_digest).toBe('d1')
    expect(input.paths[0]).toMatchObject({ route_id: 'r1', pool_id: 'p1', servers: [], websocket: true })
    expect(input.https_only).toBe(true)
  })

  it('matches certificate names like the server', () => {
    expect(sanCovers('*.example.com', 'shop.example.com')).toBe(true)
    expect(sanCovers('*.example.com', 'a.b.example.com')).toBe(false)
    expect(sanCovers('Shop.example.com', 'shop.EXAMPLE.com')).toBe(true)
  })

  it('moves a server between paths and never leaves a path without a box', () => {
    const d = draft()
    const s = d.paths[1]!.servers[0]!
    expect(moveServer(d, s.key, d.paths[0]!.key)).toBe(true)
    expect(d.paths[0]!.servers.map((x) => x.url)).toEqual(['http://10.0.0.5:8080', '10.0.0.6:8080', 'https://api.internal'])
    expect(d.paths[1]!.servers).toHaveLength(1)
    expect(d.paths[1]!.servers[0]!.url).toBe('')
    expect(moveServer(d, s.key, d.paths[0]!.key)).toBe(false)
  })
})

describe('WS-03 map layout', () => {
  it('lays out visitors → domain → paths → servers without overlaps', () => {
    const d = draft()
    const l = layoutMap(d)
    const kinds = l.nodes.map((n) => n.kind)
    expect(kinds.filter((k) => k === 'server')).toHaveLength(4)
    expect(kinds.filter((k) => k === 'path')).toHaveLength(2)
    // one edge visitors→domain, one per path, one per server
    expect(l.edges).toHaveLength(1 + 2 + 4)
    const servers = l.nodes.filter((n) => n.kind === 'server').sort((a, b) => a.y - b.y)
    servers.slice(1).forEach((n, i) => expect(n.y).toBeGreaterThanOrEqual(servers[i]!.y + servers[i]!.h))
    for (const n of l.nodes) {
      expect(n.x + n.w).toBeLessThanOrEqual(l.width)
      expect(n.y + n.h).toBeLessThanOrEqual(l.height)
    }
    const visitors = l.nodes.find((n) => n.kind === 'visitors')!
    const domain = l.nodes.find((n) => n.kind === 'domain')!
    expect(visitors.y).toBe(domain.y)
    expect(domain.x).toBeGreaterThan(visitors.x + visitors.w)
  })

  it('renders the map with HTTPS state, health and refused servers', () => {
    const d = draft()
    d.paths[0]!.routeId = 'r1'
    const w = mount(SiteMap, {
      props: { draft: d, https: true, httpsOnly: true, health: { r1: { health: 'degraded' } }, blocked: [d.paths[0]!.servers[0]!.key] },
    })
    expect(w.text()).toContain('Shop.Example.com'.toLowerCase())
    expect(w.text()).toContain('HTTPS only')
    expect(w.text()).toContain('some servers down')
    expect(w.findAll('[data-testid="map-server"]')).toHaveLength(4)
    expect(w.findAll('.node.blocked')).toHaveLength(1)
    expect(w.find('[draggable="true"]').exists()).toBe(false)
  })

  it('emits drops only when editable', async () => {
    const d = draft()
    const w = mount(SiteMap, { props: { draft: d, https: false, editable: true } })
    const target = w.findAll('[data-testid="map-path"]')[1]!
    const data = new Map([['application/x-rustgate-map', JSON.stringify({ type: 'server', key: d.paths[0]!.servers[0]!.key })]])
    await target.trigger('drop', { dataTransfer: { getData: (k: string) => data.get(k) ?? '' } })
    expect(w.emitted('dropServer')?.[0]).toEqual([d.paths[1]!.key, d.paths[0]!.servers[0]!.key])
    const domain = w.find('[data-testid="map-domain"]')
    await domain.trigger('drop', { dataTransfer: { getData: () => JSON.stringify({ type: 'new-path' }) } })
    expect(w.emitted('dropPath')).toHaveLength(1)
    await w.findAll('[data-testid="map-path"]')[0]!.trigger('click')
    expect(w.emitted('select')?.[0]).toEqual([`path:${d.paths[0]!.key}`])
  })
})

describe('WS-03 go live', () => {
  type Reply = { status?: number; body: unknown }
  function stub(replies: Record<string, Reply | Reply[]>) {
    const calls: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      const key = `${init?.method ?? 'GET'} ${url}`
      calls.push(key)
      const r = Object.entries(replies).find(([k]) => key.startsWith(k))?.[1]
      const reply = Array.isArray(r) ? (r.length > 1 ? r.shift()! : r[0]!) : r
      return new Response(JSON.stringify(reply?.body ?? {}), { status: reply?.status ?? 200 })
    }))
    return calls
  }
  const gw = { body: { id: 'g', active_revision: 3 } }
  const rev = { body: { id: 'r', status: 'valid', issues: [] } }

  it('publishes and waits for the job on a development gateway', async () => {
    const calls = stub({
      'GET /api/v1/gateways/g': gw,
      'POST /api/v1/revisions': rev,
      'POST /api/v1/changes/c/execute': { body: { job_id: 'j', change_id: 'c', status: 'queued' } },
      'POST /api/v1/changes': { body: { id: 'c', requires_approval: false } },
      'GET /api/v1/jobs/j': [{ body: { status: 'running' } }, { body: { status: 'succeeded' } }],
    })
    expect(await goLive('g', { pollMs: 1 })).toEqual({ kind: 'live' })
    expect(calls.filter((c) => c.startsWith('GET /api/v1/jobs'))).toHaveLength(2)
  })

  it('stops at approval on production and never executes', async () => {
    const calls = stub({ 'GET /api/v1/gateways/g': gw, 'POST /api/v1/revisions': rev, 'POST /api/v1/changes': { body: { id: 'c', requires_approval: true } } })
    expect(await goLive('g')).toEqual({ kind: 'approval', changeId: 'c' })
    expect(calls.some((c) => c.includes('/execute'))).toBe(false)
  })

  it('reports a forbidden role and an invalid revision', async () => {
    stub({ 'GET /api/v1/gateways/g': gw, 'POST /api/v1/revisions': { status: 403, body: { code: 'forbidden', message: 'no' } } })
    expect(await goLive('g')).toEqual({ kind: 'forbidden' })
    stub({ 'GET /api/v1/gateways/g': gw, 'POST /api/v1/revisions': { body: { id: 'r', status: 'invalid', issues: [{ code: 'x', message: 'pool down' }] } } })
    expect(await goLive('g')).toEqual({ kind: 'invalid', issues: ['pool down'] })
  })
})

describe('WS-03 HTTPS chooser', () => {
  function stubCerts(enabled: boolean, certs: unknown[]) {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const body = url.startsWith('/api/v1/acme') ? { enabled, ready: enabled } : certs
      return new Response(JSON.stringify(body), { status: 200 })
    }))
  }
  const props = { host: 'shop.example.com', mode: 'auto' as const, httpsOnly: true }

  it('moves off "automatic" when ACME is off, to a matching certificate if one exists', async () => {
    stubCerts(false, [{ id: 'c1', name: 'shop', sans: ['*.example.com'], not_after: '2030-01-01T00:00:00Z', source: 'upload' }])
    const w = mount(HttpsChooser, { props })
    await flushPromises()
    expect(w.emitted('change')?.[0]?.[0]).toEqual({ mode: 'existing', certificateId: 'c1', httpsOnly: true })
  })

  it('falls back to upload without a matching certificate, and keeps automatic when ACME is on', async () => {
    stubCerts(false, [{ id: 'c2', name: 'other', sans: ['other.test'], not_after: '2030-01-01T00:00:00Z', source: 'upload' }])
    const off = mount(HttpsChooser, { props })
    await flushPromises()
    expect(off.emitted('change')?.[0]?.[0]).toEqual({ mode: 'upload', certificateId: undefined, httpsOnly: true })
    stubCerts(true, [])
    const on = mount(HttpsChooser, { props })
    await flushPromises()
    expect(on.emitted('change')).toBeUndefined()
  })
})
