// UX-01: first-run guidance (H1 network warnings, H2 Overview checklist).
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import FirstRunChecklist from '../../src/components/FirstRunChecklist.vue'
import NetworkWarnings from '../../src/components/NetworkWarnings.vue'
import { session } from '../../src/session'
import type { S } from '../../src/api/client'

const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:p(.*)*', component: { template: '<div />' } }] })
const as = (permissions: string[]) => {
  session.me = { id: 'u', username: 'u', display_name: 'U', profile: 'pilot', grants: [], permissions } as unknown as S['Me']
}
beforeEach(() => localStorage.clear())
afterEach(() => (session.me = null))

const gw = (over: Partial<S['Gateway']> = {}) => ({ id: 'g1', name: 'default', active_revision: 0, approved_networks: [], proxy_state: 'not_ready', ...over }) as S['Gateway']
const route = (requests_15m = 0) => ({ route_id: 'r', host: 'shop.example.test', prefix: '/', pool_name: 'p', published: false, requests_15m }) as S['Overview']['routes'][number]
const pool = (warnings: { address: string; reason: string; suggested_network: string | null }[] = []) => ({ id: 'p', name: 'p', network_warnings: warnings }) as unknown as S['Pool']
const blocked = { address: '127.0.0.1:8081', reason: 'destination 127.0.0.1 is loopback and not in an approved network', suggested_network: '127.0.0.1/32' }

const mountList = (props: Record<string, unknown>) =>
  mount(FirstRunChecklist, { props: { gateway: gw(), routes: [], pools: [], pendingChanges: 0, ...props }, global: { plugins: [router] } })
const done = (w: ReturnType<typeof mountList>) => ['networks', 'pool', 'route', 'publish', 'traffic'].map((s) => w.get(`[data-testid=step-${s}]`).attributes('data-done'))

describe('FirstRunChecklist', () => {
  it('starts at step one on a fresh install and links to the right form', () => {
    as(['save_route_draft', 'manage_allowlists'])
    const w = mountList({})
    expect(w.get('[data-testid=first-run-progress]').text()).toBe('0 of 5 done')
    expect(w.get('[data-testid=step-networks]').classes()).toContain('next')
    expect(w.get('[data-testid=step-networks] a').attributes('href')).toBe('/settings?tab=gateway')
  })
  it('does not tick the pool step while its targets are outside approved networks', () => {
    as(['save_route_draft'])
    const w = mountList({ pools: [pool([blocked])] })
    expect(done(w)).toEqual(['false', 'false', 'false', 'false', 'false'])
    expect(w.get('[data-testid=step-pool]').text()).toContain('1 target is outside approved networks')
    expect(w.get('[data-testid=step-networks]').text()).toContain('An administrator approves these')
  })
  it('follows real state through publish and points at a waiting change', () => {
    as(['save_route_draft'])
    const w = mountList({ gateway: gw({ approved_networks: ['127.0.0.0/8'] }), pools: [pool()], routes: [route()], pendingChanges: 1 })
    expect(done(w)).toEqual(['true', 'true', 'true', 'false', 'false'])
    expect(w.get('[data-testid=step-publish] a').attributes('href')).toBe('/changes')
  })
  it('names the first route in the test command, then disappears once traffic flows', async () => {
    as(['save_route_draft'])
    const live = { gateway: gw({ active_revision: 1, approved_networks: ['127.0.0.0/8'] }), pools: [pool()] }
    const w = mountList({ ...live, routes: [route(0)] })
    expect(w.get('[data-testid=step-traffic]').text()).toContain('curl -H "Host: shop.example.test"')
    await w.setProps({ routes: [route(3)] })
    expect(w.find('[data-testid=first-run]').exists()).toBe(false)
  })
  it('is not shown to people who cannot configure routes, and stays hidden once hidden', async () => {
    as(['view_health'])
    expect(mountList({}).find('[data-testid=first-run]').exists()).toBe(false)
    as(['save_route_draft'])
    const w = mountList({})
    await w.get('button').trigger('click')
    expect(w.find('[data-testid=first-run]').exists()).toBe(false)
    expect(mountList({}).find('[data-testid=first-run]').exists()).toBe(false)
  })
})

describe('NetworkWarnings', () => {
  const metadata = { address: '169.254.169.254:80', reason: 'destination 169.254.169.254 is a cloud metadata endpoint', suggested_network: null }
  it('gives administrators a pre-filled link and says nothing is saved yet', () => {
    as(['manage_allowlists'])
    const w = mount(NetworkWarnings, { props: { items: [{ pool: 'p', ...blocked }] }, global: { plugins: [router] } })
    expect(w.text()).toContain('127.0.0.1:8081 in pool p')
    expect(w.get('[data-testid=approve-networks]').attributes('href')).toBe('/settings?tab=gateway&approve=127.0.0.1/32')
    expect(w.text()).toContain('nothing changes until you save')
  })
  it('tells others to ask an administrator, and never offers to approve a forbidden address', () => {
    as(['save_route_draft'])
    const w = mount(NetworkWarnings, { props: { items: [{ pool: 'p', ...blocked }, { pool: 'p', ...metadata }] }, global: { plugins: [router] } })
    expect(w.find('[data-testid=approve-networks]').exists()).toBe(false)
    expect(w.text()).toContain('Ask an administrator to approve 127.0.0.1/32')
    expect(w.text()).toContain('169.254.169.254:80 can never be an upstream')
    expect(w.text()).not.toContain('169.254.169.254/32')
  })
  it('renders nothing when every target is allowed', () => {
    expect(mount(NetworkWarnings, { props: { items: [] }, global: { plugins: [router] } }).html()).not.toContain('warning')
  })
})

describe('FirstRunChecklist after setup', () => {
  it('counts the pool as done when pools were not fetched but a route exists', () => {
    as(['save_route_draft'])
    const w = mountList({ gateway: gw({ active_revision: 1, approved_networks: ['10.0.0.0/8'] }), pools: null, routes: [route(0)] })
    expect(done(w)).toEqual(['true', 'true', 'true', 'true', 'false'])
  })
  it('stays away once a gateway has published more than once, even with no recent traffic', () => {
    as(['save_route_draft'])
    const w = mountList({ gateway: gw({ active_revision: 2, approved_networks: ['10.0.0.0/8'] }), pools: null, routes: [route(0)] })
    expect(w.find('[data-testid=first-run]').exists()).toBe(false)
  })
})
