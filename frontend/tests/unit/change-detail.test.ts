import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import ChangeDetailView from '../../src/views/ChangeDetailView.vue'
import { session } from '../../src/session'

const future = new Date(Date.now() + 600_000).toISOString()

function change(over: Record<string, unknown> = {}) {
  return {
    id: 'c1', kind: 'scale', resource_type: 'service', resource_id: 's1', environment: 'production', payload: { replicas: 3 },
    base_version: 1, digest: 'sha256:abc', summary: 'Scale web to 3', requires_approval: true, requested_by: 'u-req',
    requested_by_name: 'requester', status: 'pending_approval', created_at: new Date().toISOString(), version: 1,
    approvals: [], job: null, can_approve: false, ...over,
  }
}

async function render(body: Record<string, unknown>, permissions: string[], userId = 'u-other') {
  session.me = { user_id: userId, username: 'x', display_name: 'x', permissions, profile: 'production', csrf_token: 't', grants: [] }
  const calls: { url: string; init?: RequestInit }[] = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init })
    return new Response(JSON.stringify(init?.method === 'POST' ? { job_id: 'j1', change_id: 'c1', status: 'queued' } : body), { status: 200 })
  }))
  vi.stubGlobal('EventSource', undefined)
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/changes/:id', component: ChangeDetailView }] })
  await router.push('/changes/c1')
  const w = mount(ChangeDetailView, { global: { plugins: [router] } })
  await flushPromises()
  return { w, calls }
}

afterEach(() => {
  vi.unstubAllGlobals()
  session.me = null
})

describe('ChangeDetailView', () => {
  it('tells the requester they cannot approve their own change', async () => {
    const { w } = await render(change(), ['approve_change', 'execute_change'], 'u-req')
    expect(w.find('[data-testid=approve]').exists()).toBe(false)
    expect(w.text()).toContain('another eligible user must approve')
    expect(w.find('[data-testid=execute]').exists()).toBe(false)
  })

  it('approves the exact change digest', async () => {
    const { w, calls } = await render(change({ can_approve: true }), ['approve_change'])
    await w.find('[data-testid=approve]').trigger('click')
    await flushPromises()
    const post = calls.find((c) => c.init?.method === 'POST')!
    expect(post.url).toBe('/api/v1/changes/c1/approve')
    expect(JSON.parse(String(post.init!.body))).toEqual({ digest: 'sha256:abc' })
  })

  it('does not offer execute with an approval for a different digest', async () => {
    const stale = { id: 'a1', approver: 'u2', approver_name: 'approver', base_version: 1, digest: 'sha256:old', created_at: new Date().toISOString(), expires_at: future }
    const { w } = await render(change({ approvals: [stale], status: 'approved' }), ['execute_change'])
    expect(w.text()).toContain('digest mismatch')
    expect(w.find('[data-testid=execute]').exists()).toBe(false)
  })

  it('executes with an idempotency key once validly approved', async () => {
    const ok = { id: 'a1', approver: 'u2', approver_name: 'approver', base_version: 1, digest: 'sha256:abc', created_at: new Date().toISOString(), expires_at: future }
    const { w, calls } = await render(change({ approvals: [ok], status: 'approved' }), ['execute_change'])
    await w.find('[data-testid=execute]').trigger('click')
    await flushPromises()
    const post = calls.find((c) => c.init?.method === 'POST')!
    expect(post.url).toBe('/api/v1/changes/c1/execute')
    const key = (post.init!.headers as Record<string, string>)['idempotency-key']
    expect(key).toMatch(/^[0-9a-f-]{36}$/)
  })
})
