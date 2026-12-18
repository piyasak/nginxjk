<script setup lang="ts">
import { computed } from 'vue'
import type { S } from '../api/client'

const props = defineProps<{ topology: S['Topology'] }>()
const columns = ['gateway', 'route', 'pool', 'target', 'service']
const colors: Record<string, string> = { healthy: '#1f7a4d', degraded: '#9a6400', down: '#b42318', unknown: '#8a93a6' }

const layout = computed(() => {
  const pos = new Map<string, { x: number; y: number }>()
  const counts: number[] = columns.map(() => 0)
  for (const n of props.topology.nodes) {
    const c = Math.max(0, columns.indexOf(n.kind))
    const row = counts[c] ?? 0
    counts[c] = row + 1
    pos.set(n.id, { x: 20 + c * 210, y: 20 + row * 46 })
  }
  const height = Math.max(80, ...counts.map((c) => c * 46 + 30))
  return { pos, height }
})
</script>

<template>
  <svg :viewBox="`0 0 ${columns.length * 210 + 20} ${layout.height}`" width="100%" role="img" aria-label="Topology">
    <g v-for="e in topology.edges" :key="e.from + e.to">
      <line
        v-if="layout.pos.get(e.from) && layout.pos.get(e.to)"
        :x1="(layout.pos.get(e.from)?.x ?? 0) + 180" :y1="(layout.pos.get(e.from)?.y ?? 0) + 15"
        :x2="layout.pos.get(e.to)?.x ?? 0" :y2="(layout.pos.get(e.to)?.y ?? 0) + 15"
        stroke="#c3c9d5"
      />
    </g>
    <g v-for="n in topology.nodes" :key="n.id" :transform="`translate(${layout.pos.get(n.id)?.x ?? 0},${layout.pos.get(n.id)?.y ?? 0})`">
      <rect width="180" height="30" rx="4" fill="#fff" :stroke="colors[n.status] ?? colors.unknown" :stroke-dasharray="n.status === 'unknown' ? '4 3' : undefined" stroke-width="2" />
      <text x="8" y="19" font-size="11">{{ n.kind }}: {{ n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label }}{{ n.simulated ? ' (sim)' : '' }}</text>
    </g>
  </svg>
</template>
