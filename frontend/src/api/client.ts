// Typed client for the RustGate REST API. Types come from the generated OpenAPI schema.
import type { components } from './schema'

export type S = components['schemas']

export interface FieldError {
  field: string
  message: string
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fieldErrors: FieldError[] = [],
    public requestId?: string,
    public details?: unknown,
  ) {
    super(message)
  }
}

let csrfToken = ''
export function setCsrf(token: string): void {
  csrfToken = token
}

export interface Result<T> {
  data: T
  etag?: string
  status: number
}

type Body = Record<string, unknown> | unknown[] | FormData | undefined

async function request<T>(method: string, path: string, body?: Body, headers: Record<string, string> = {}): Promise<Result<T>> {
  const h: Record<string, string> = { accept: 'application/json', ...headers }
  if (method !== 'GET' && csrfToken) h['x-csrf-token'] = csrfToken
  let payload: BodyInit | undefined
  if (body instanceof FormData) {
    payload = body
  } else if (body !== undefined) {
    h['content-type'] = 'application/json'
    payload = JSON.stringify(body)
  }
  const res = await fetch(path, { method, headers: h, body: payload, credentials: 'same-origin' })
  const text = await res.text()
  let data: unknown = undefined
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = text
    }
  }
  if (!res.ok) {
    const e = (data ?? {}) as { code?: string; message?: string; field_errors?: FieldError[]; request_id?: string; details?: unknown }
    if (res.status === 401) window.dispatchEvent(new CustomEvent('rustgate:unauthorized'))
    throw new ApiError(res.status, e.code ?? 'error', e.message ?? res.statusText, e.field_errors ?? [], e.request_id, e.details)
  }
  return { data: data as T, etag: res.headers.get('etag') ?? undefined, status: res.status }
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: Body, headers?: Record<string, string>) => request<T>('POST', path, body ?? {}, headers),
  patch: <T>(path: string, body: Body, etag?: string) => request<T>('PATCH', path, body, etag ? { 'if-match': etag } : {}),
  put: <T>(path: string, body: Body) => request<T>('PUT', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
}

export function idempotencyKey(): string {
  return crypto.randomUUID()
}

/// Query string from defined values only.
export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  }
  const s = p.toString()
  return s ? `?${s}` : ''
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    const fields = e.fieldErrors.map((f) => `${f.field}: ${f.message}`).join('; ')
    return `${e.message}${fields ? ` (${fields})` : ''}${e.requestId ? ` [request ${e.requestId.slice(0, 8)}]` : ''}`
  }
  return e instanceof Error ? e.message : String(e)
}
