import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, errorText, qs, setCsrf } from '../../src/api/client'

function mockFetch(status: number, body: unknown, headers: Record<string, string> = {}) {
  const fn = vi.fn(async (..._args: [string, RequestInit?]) => new Response(body === undefined ? '' : JSON.stringify(body), { status, headers }))
  vi.stubGlobal('fetch', fn)
  return fn
}

afterEach(() => {
  vi.unstubAllGlobals()
  setCsrf('')
})

describe('api client', () => {
  it('sends the CSRF token on mutating requests only', async () => {
    setCsrf('tok')
    const f = mockFetch(200, {})
    await api.get('/x')
    await api.post('/y', { a: 1 })
    const getHeaders = f.mock.calls[0]![1]!.headers as Record<string, string>
    const postHeaders = f.mock.calls[1]![1]!.headers as Record<string, string>
    expect(getHeaders['x-csrf-token']).toBeUndefined()
    expect(postHeaders['x-csrf-token']).toBe('tok')
    expect(postHeaders['content-type']).toBe('application/json')
  })

  it('sends If-Match only when an etag is given and returns the etag', async () => {
    const f = mockFetch(200, { ok: true }, { etag: '"4"' })
    const r = await api.patch('/r', {}, '"3"')
    expect((f.mock.calls[0]![1]!.headers as Record<string, string>)['if-match']).toBe('"3"')
    expect(r.etag).toBe('"4"')
    await api.patch('/r', {})
    expect((f.mock.calls[1]![1]!.headers as Record<string, string>)['if-match']).toBeUndefined()
  })

  it('passes the idempotency key header through', async () => {
    const f = mockFetch(202, { job_id: 'j' })
    await api.post('/api/v1/changes/1/execute', {}, { 'idempotency-key': 'k1' })
    expect((f.mock.calls[0]![1]!.headers as Record<string, string>)['idempotency-key']).toBe('k1')
  })

  it('maps error bodies to ApiError with field errors and request id', async () => {
    mockFetch(422, { code: 'validation_failed', message: 'invalid', field_errors: [{ field: 'host', message: 'bad host' }], request_id: 'req-1' })
    const err = await api.post('/routes', {}).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(errorText(err)).toContain('host: bad host')
    expect(errorText(err)).toContain('req-1')
  })

  it('announces 401 so the shell can return to login', async () => {
    mockFetch(401, { code: 'unauthenticated', message: 'login required' })
    const seen = vi.fn()
    window.addEventListener('rustgate:unauthorized', seen)
    await api.get('/api/v1/session').catch(() => undefined)
    expect(seen).toHaveBeenCalledOnce()
  })

  it('builds query strings from defined values only', () => {
    expect(qs({ a: 1, b: undefined, c: '', d: null, e: false })).toBe('?a=1&e=false')
    expect(qs({})).toBe('')
  })
})
