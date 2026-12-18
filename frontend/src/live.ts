// Server-sent invalidations: refetch through normal authorized endpoints.
import { onBeforeUnmount } from 'vue'

type Listener = (topic: string) => void
const listeners = new Set<Listener>()
let source: EventSource | null = null

function ensure(): void {
  if (source || typeof EventSource === 'undefined') return
  source = new EventSource('/api/v1/stream')
  source.addEventListener('invalidate', (ev) => {
    try {
      const msg = JSON.parse((ev as MessageEvent).data) as { topic: string }
      listeners.forEach((l) => l(msg.topic))
    } catch {
      /* ignore malformed */
    }
  })
  source.onerror = () => {
    source?.close()
    source = null
    setTimeout(ensure, 3000)
  }
}

/// Call `refresh` when any of the topics changes (or on '*').
export function useLive(topics: string[], refresh: () => void): void {
  ensure()
  let timer: ReturnType<typeof setTimeout> | null = null
  const l: Listener = (t) => {
    if (t === '*' || topics.includes(t)) {
      if (timer) clearTimeout(timer)
      timer = setTimeout(refresh, 250)
    }
  }
  listeners.add(l)
  onBeforeUnmount(() => listeners.delete(l))
}
