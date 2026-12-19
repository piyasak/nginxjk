// Websites flow (WS-03): the draft model behind the wizard and the map editor, the map
// layout, and the one-button go-live. The server validates everything again.
import { api, ApiError, idempotencyKey, type S } from './api/client'

export interface ServerDraft {
  key: string
  url: string
}

export interface PathDraft {
  key: string
  routeId?: string
  prefix: string
  servers: ServerDraft[]
  /// Kept for paths that use an existing pool the map can't edit (Swarm services).
  poolId?: string
  poolKind?: string
  poolName?: string
  stripPrefix: boolean
  websocket: boolean
}

export type HttpsMode = 'auto' | 'upload' | 'existing' | 'none'

export interface SiteDraft {
  host: string
  originalHost?: string
  digest?: string
  httpsMode: HttpsMode
  certificateId?: string
  httpsOnly: boolean
  paths: PathDraft[]
}

let seq = 0
export const newKey = (prefix = 'k'): string => `${prefix}${++seq}`

export function newServer(url = ''): ServerDraft {
  return { key: newKey('s'), url }
}

export function newPath(prefix = '/'): PathDraft {
  return { key: newKey('p'), prefix, servers: [newServer()], stripPrefix: false, websocket: false }
}

export function emptyDraft(): SiteDraft {
  return { host: '', httpsMode: 'auto', httpsOnly: true, paths: [newPath('/')] }
}

export function draftFromSite(site: S['Site']): SiteDraft {
  return {
    host: site.host,
    originalHost: site.host,
    digest: site.digest,
    httpsMode: site.certificate ? 'existing' : 'none',
    certificateId: site.certificate?.id,
    httpsOnly: site.https_only,
    paths: site.paths.map((p) => ({
      key: newKey('p'),
      routeId: p.route_id,
      prefix: p.prefix,
      servers: p.servers.map((s) => newServer(s)),
      poolId: p.pool_kind === 'static' ? undefined : p.pool_id,
      poolKind: p.pool_kind,
      poolName: p.pool_name,
      stripPrefix: p.strip_prefix,
      websocket: p.websocket,
    })),
  }
}

/// Request body for check/save. Empty server boxes are dropped; HTTPS settings only
/// apply when a certificate is chosen.
export function toInput(d: SiteDraft, gatewayId?: string): S['SiteInput'] {
  const cert = d.httpsMode === 'none' ? undefined : d.certificateId
  return {
    gateway_id: gatewayId ?? null,
    host: d.host,
    original_host: d.originalHost && d.originalHost !== d.host.trim().toLowerCase() ? d.originalHost : null,
    base_digest: d.digest ?? null,
    certificate_id: cert ?? null,
    https_only: !!cert && d.httpsOnly,
    paths: d.paths.map((p) => ({
      route_id: p.routeId ?? null,
      prefix: p.prefix,
      servers: p.poolId ? [] : p.servers.map((s) => s.url.trim()).filter(Boolean),
      pool_id: p.poolId ?? null,
      strip_prefix: p.stripPrefix,
      websocket: p.websocket,
    })),
  }
}

export type Issue = S['SiteIssue']

/// Issues whose field is `field` or inside it (`paths[0]` matches `paths[0].servers[1]`).
export function issuesFor(issues: Issue[], field: string): Issue[] {
  return issues.filter((i) => i.field === field || i.field.startsWith(`${field}.`) || i.field.startsWith(`${field}[`))
}

export const hasErrors = (issues: Issue[]): boolean => issues.some((i) => i.severity === 'error')

/// Does a certificate name (possibly `*.example.com`) cover the host? Mirrors the server.
export function sanCovers(san: string, host: string): boolean {
  const s = san.toLowerCase()
  const h = host.toLowerCase()
  if (s.startsWith('*.')) {
    const dot = h.indexOf('.')
    return dot > 0 && h.slice(dot + 1) === s.slice(2)
  }
  return s === h
}

/// The host as the server will store it, for previews (the server is authoritative).
export function displayHost(raw: string): string {
  return raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/$/, '')
}

// ------------------------------------------------------------------ map layout

export type NodeKind = 'visitors' | 'domain' | 'path' | 'server'

export interface MapNode {
  id: string
  kind: NodeKind
  x: number
  y: number
  w: number
  h: number
  pathKey?: string
  serverKey?: string
}

export interface MapEdge {
  id: string
  from: string
  to: string
  d: string
}

export interface MapLayout {
  width: number
  height: number
  nodes: MapNode[]
  edges: MapEdge[]
}

export const MAP = { nodeW: 168, serverW: 210, nodeH: 56, gapY: 14, colGap: 56, pad: 12 }

/// Columns: visitors → domain → paths → servers. Each path takes as many rows as it has
/// servers (at least one); visitors and the domain sit in the vertical middle.
export function layoutMap(d: Pick<SiteDraft, 'paths'>): MapLayout {
  const { nodeW, serverW, nodeH, gapY, colGap, pad } = MAP
  const col = (i: number) => pad + i * (nodeW + colGap)
  const nodes: MapNode[] = []
  const edges: MapEdge[] = []
  const row = nodeH + gapY
  let y = pad
  const curve = (a: MapNode, b: MapNode): string => {
    const x1 = a.x + a.w
    const y1 = a.y + a.h / 2
    const x2 = b.x
    const y2 = b.y + b.h / 2
    const mx = (x1 + x2) / 2
    return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`
  }
  const pathNodes: MapNode[] = []
  for (const p of d.paths) {
    const rows = Math.max(1, p.servers.length)
    const blockH = rows * row - gapY
    const pn: MapNode = { id: `path:${p.key}`, kind: 'path', x: col(2), y: y + (blockH - nodeH) / 2, w: nodeW, h: nodeH, pathKey: p.key }
    pathNodes.push(pn)
    nodes.push(pn)
    p.servers.forEach((s, i) => {
      const sn: MapNode = { id: `server:${s.key}`, kind: 'server', x: col(3), y: y + i * row, w: serverW, h: nodeH, pathKey: p.key, serverKey: s.key }
      nodes.push(sn)
      edges.push({ id: `${pn.id}->${sn.id}`, from: pn.id, to: sn.id, d: curve(pn, sn) })
    })
    y += rows * row
  }
  const contentH = Math.max(nodeH, y - gapY - pad)
  const midY = pad + (contentH - nodeH) / 2
  const visitors: MapNode = { id: 'visitors', kind: 'visitors', x: col(0), y: midY, w: nodeW, h: nodeH }
  const domain: MapNode = { id: 'domain', kind: 'domain', x: col(1), y: midY, w: nodeW, h: nodeH }
  nodes.unshift(visitors, domain)
  edges.unshift({ id: 'visitors->domain', from: 'visitors', to: 'domain', d: curve(visitors, domain) })
  pathNodes.forEach((pn) => edges.push({ id: `domain->${pn.id}`, from: 'domain', to: pn.id, d: curve(domain, pn) }))
  return { width: col(3) + serverW + pad, height: contentH + 2 * pad, nodes, edges }
}

/// Move a server from one path to another (drag and drop on the map). Returns false
/// when nothing moved.
export function moveServer(d: SiteDraft, serverKey: string, toPathKey: string): boolean {
  const from = d.paths.find((p) => p.servers.some((s) => s.key === serverKey))
  const to = d.paths.find((p) => p.key === toPathKey)
  if (!from || !to || from === to || to.poolId) return false
  const idx = from.servers.findIndex((s) => s.key === serverKey)
  const [server] = from.servers.splice(idx, 1)
  if (!server) return false
  to.servers = to.servers.filter((s) => s.url.trim() !== '')
  to.servers.push(server)
  if (from.servers.length === 0) from.servers.push(newServer())
  return true
}

// ------------------------------------------------------------------ go live

export type GoLive =
  | { kind: 'live' }
  | { kind: 'approval'; changeId: string }
  | { kind: 'forbidden' }
  | { kind: 'invalid'; issues: string[] }
  | { kind: 'failed'; error: string }

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

/// One button: revision → publish change → execute. Production changes stop at
/// "pending approval"; nothing here bypasses approvals or permissions.
export async function goLive(gatewayId: string, opts: { pollMs?: number; timeoutMs?: number } = {}): Promise<GoLive> {
  const pollMs = opts.pollMs ?? 500
  const timeoutMs = opts.timeoutMs ?? 60000
  try {
    const gw = (await api.get<S['Gateway']>(`/api/v1/gateways/${gatewayId}`)).data
    const rev = (await api.post<S['Revision']>('/api/v1/revisions', { gateway_id: gatewayId, expected_active_revision: gw.active_revision })).data
    if (rev.status !== 'valid') return { kind: 'invalid', issues: rev.issues.map((i) => i.message) }
    const ch = (await api.post<S['Change']>('/api/v1/changes', { kind: 'publish', revision_id: rev.id })).data
    if (ch.requires_approval) return { kind: 'approval', changeId: ch.id }
    const acc = (await api.post<S['Accepted']>(`/api/v1/changes/${ch.id}/execute`, {}, { 'idempotency-key': idempotencyKey() })).data
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      const job = (await api.get<S['Job']>(`/api/v1/jobs/${acc.job_id}`)).data
      if (job.status === 'succeeded') return { kind: 'live' }
      if (['failed', 'partial', 'unknown', 'cancelled'].includes(job.status)) return { kind: 'failed', error: job.error ?? job.status }
      await sleep(pollMs)
    }
    return { kind: 'failed', error: 'timed out waiting for the gateway' }
  } catch (e) {
    if (e instanceof ApiError && e.status === 403) return { kind: 'forbidden' }
    if (e instanceof ApiError && e.code === 'revision_not_valid') return { kind: 'invalid', issues: [e.message] }
    return { kind: 'failed', error: e instanceof Error ? e.message : String(e) }
  }
}

/// Order a certificate and wait for it (automatic HTTPS).
export async function requestCertificate(
  host: string,
  gatewayId: string | undefined,
  onStep: (step: string) => void,
  opts: { pollMs?: number; timeoutMs?: number } = {},
): Promise<S['AcmeOrder']> {
  const pollMs = opts.pollMs ?? 1000
  const deadline = Date.now() + (opts.timeoutMs ?? 180000)
  let order = (await api.post<S['AcmeOrder']>('/api/v1/acme/orders', { gateway_id: gatewayId ?? null, hosts: [host] })).data
  while (order.status === 'pending' && Date.now() < deadline) {
    onStep(order.step)
    await sleep(pollMs)
    order = (await api.get<S['AcmeOrder']>(`/api/v1/acme/orders/${order.id}`)).data
  }
  return order
}

/// The server box an issue field like `paths[1].servers[0]` points at. Server indexes
/// count only non-empty boxes, as sent by `toInput`.
export function serverForField(d: SiteDraft, field: string): ServerDraft | undefined {
  const m = /^paths\[(\d+)\]\.servers\[(\d+)\]$/.exec(field)
  if (!m) return undefined
  const p = d.paths[Number(m[1])]
  return p?.servers.filter((s) => s.url.trim() !== '')[Number(m[2])]
}

/// Server boxes the gateway would refuse (from live check issues).
export function blockedFromIssues(d: SiteDraft, issues: Issue[]): string[] {
  return issues
    .filter((i) => i.code === 'server_needs_approval' || i.code === 'server_forbidden')
    .map((i) => serverForField(d, i.field)?.key)
    .filter((k): k is string => !!k)
}

/// Server boxes the gateway would refuse (from a saved site's network warnings).
export function blockedFromSite(d: SiteDraft, site: S['Site']): string[] {
  const keys: string[] = []
  site.paths.forEach((p, i) => {
    const addrs = new Set(p.network_warnings.map((w) => w.address))
    d.paths[i]?.servers.forEach((s) => {
      if ([...addrs].some((a) => s.url.endsWith(`://${a}`) || s.url === a)) keys.push(s.key)
    })
  })
  return keys
}

export function healthByRoute(routes: S['RouteHealth'][]): Record<string, { health: string; healthy?: number | null; total?: number | null }> {
  return Object.fromEntries(routes.map((r) => [r.route_id, { health: r.health, healthy: r.healthy_targets, total: r.total_targets }]))
}
