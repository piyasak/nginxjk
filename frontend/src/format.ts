export function ago(iso?: string | null): string {
  if (!iso) return 'never'
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 0) return 'just now'
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}

export function dt(iso?: string | null): string {
  return iso ? new Date(iso).toLocaleString() : '—'
}

export function short(id?: string | null, n = 8): string {
  return id ? id.slice(0, n) : '—'
}

export function pct(part: number, total: number): string {
  return total > 0 ? `${((part / total) * 100).toFixed(1)}%` : '—'
}

/// Human description of an unknown/stale value; never renders as healthy.
export function stateClass(s?: string | null): string {
  switch (s) {
    case 'healthy':
    case 'ready':
    case 'in_sync':
    case 'fresh':
    case 'succeeded':
    case 'delivered':
    case 'resolved':
    case 'closed':
    case 'migrated':
      return 'ok'
    case 'degraded':
    case 'at_risk':
    case 'pending_approval':
    case 'approved':
    case 'queued':
    case 'running':
    case 'acknowledged':
    case 'partial':
    case 'medium':
    case 'deploying':
    case 'attention':
    case 'approximated':
      return 'warn'
    case 'down':
    case 'not_ready':
    case 'drift':
    case 'failed':
    case 'lost':
    case 'stale':
    case 'critical':
    case 'high':
    case 'open':
    case 'exhausted':
    case 'rejected':
    case 'blocked':
    case 'not_migrated':
      return 'bad'
    default:
      return 'unknown'
  }
}

export function duration(secs: number): string {
  if (secs < 60) return `${Math.round(secs)}s`
  if (secs < 3600) return `${Math.round(secs / 60)}m`
  if (secs < 86400) return `${(secs / 3600).toFixed(1)}h`
  return `${(secs / 86400).toFixed(1)}d`
}
