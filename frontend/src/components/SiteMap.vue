<script setup lang="ts">
// Flow map of one website: Visitors → domain (HTTPS) → paths → servers. Read-only in the
// wizard and the list; editable (select, drag and drop) in the map editor. Boxes are
// HTML over an SVG of connectors so native drag and drop and keyboard focus work.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { t } from '../i18n'
import { displayHost, layoutMap, type SiteDraft } from '../sites'

export interface PathHealth {
  health: string
  healthy?: number | null
  total?: number | null
}

const props = withDefaults(
  defineProps<{
    draft: SiteDraft
    https: boolean
    httpsOnly?: boolean
    health?: Record<string, PathHealth>
    blocked?: string[]
    editable?: boolean
    selected?: string | null
  }>(),
  { httpsOnly: false, health: () => ({}), blocked: () => [], editable: false, selected: null },
)

const emit = defineEmits<{
  select: [id: string]
  dropServer: [pathKey: string, serverKey: string | null]
  dropPath: []
}>()

const layout = computed(() => layoutMap(props.draft))

// Shrink the whole map to fit its panel (servers must stay visible beside the form);
// below MIN_SCALE text gets too small to read, so the rest scrolls sideways instead.
const MIN_SCALE = 0.55
const box = ref<HTMLElement | null>(null)
const avail = ref(0)
let observer: ResizeObserver | null = null
onMounted(() => {
  if (!box.value || typeof ResizeObserver === 'undefined') return
  observer = new ResizeObserver((entries) => (avail.value = entries[0]?.contentRect.width ?? 0))
  observer.observe(box.value)
})
onBeforeUnmount(() => observer?.disconnect())
const scale = computed(() => (avail.value > 0 ? Math.min(1, Math.max(MIN_SCALE, avail.value / layout.value.width)) : 1))
const domainNode = computed(() => layout.value.nodes.find((n) => n.kind === 'domain'))
const pathOf = (key?: string) => props.draft.paths.find((p) => p.key === key)
const serverOf = (pathKey?: string, serverKey?: string) => pathOf(pathKey)?.servers.find((s) => s.key === serverKey)
const host = computed(() => displayHost(props.draft.host) || 'example.com')

function healthOf(pathKey?: string): PathHealth | undefined {
  const rid = pathOf(pathKey)?.routeId
  return rid ? props.health[rid] : undefined
}

const DND = 'application/x-rustgate-map'
function dragStart(ev: DragEvent, payload: Record<string, string>) {
  if (!props.editable || !ev.dataTransfer) return
  ev.dataTransfer.setData(DND, JSON.stringify(payload))
  ev.dataTransfer.setData('text/plain', JSON.stringify(payload))
  ev.dataTransfer.effectAllowed = 'move'
}
function allow(ev: DragEvent) {
  if (props.editable) ev.preventDefault()
}
function read(ev: DragEvent): Record<string, string> | null {
  const raw = ev.dataTransfer?.getData(DND) || ev.dataTransfer?.getData('text/plain')
  try {
    return raw ? (JSON.parse(raw) as Record<string, string>) : null
  } catch {
    return null
  }
}
function dropOnPath(ev: DragEvent, pathKey?: string) {
  if (!props.editable || !pathKey) return
  ev.preventDefault()
  const p = read(ev)
  if (p?.type === 'server' && p.key) emit('dropServer', pathKey, p.key)
  else if (p?.type === 'new-server') emit('dropServer', pathKey, null)
}
function dropOnDomain(ev: DragEvent) {
  if (!props.editable) return
  ev.preventDefault()
  if (read(ev)?.type === 'new-path') emit('dropPath')
}
</script>

<template>
  <div ref="box" class="sitemap-scroll">
    <div :style="{ width: `${layout.width * scale}px`, height: `${layout.height * scale}px` }">
      <div
        class="sitemap"
        :style="{ width: `${layout.width}px`, height: `${layout.height}px`, transform: scale < 1 ? `scale(${scale})` : undefined }"
        data-testid="site-map"
      >
        <svg :width="layout.width" :height="layout.height" aria-hidden="true">
          <path v-for="e in layout.edges" :key="e.id" :d="e.d" class="edge" :class="{ secure: e.from === 'visitors' && https }" />
        </svg>
        <template v-for="n in layout.nodes" :key="n.id">
          <div
            class="node"
            :class="[n.kind, { selected: selected === n.id, blocked: n.kind === 'server' && blocked.includes(n.serverKey ?? '') }]"
            :style="{ left: `${n.x}px`, top: `${n.y}px`, width: `${n.w}px`, height: `${n.h}px` }"
            :role="editable && n.kind !== 'visitors' ? 'button' : undefined"
            :tabindex="editable && n.kind !== 'visitors' ? 0 : undefined"
            :draggable="editable && n.kind === 'server' && !pathOf(n.pathKey)?.poolId"
            :data-testid="`map-${n.kind}`"
            :data-path="n.kind === 'path' ? pathOf(n.pathKey)?.prefix : undefined"
            @click="editable && n.kind !== 'visitors' && emit('select', n.id)"
            @keydown.enter="editable && n.kind !== 'visitors' && emit('select', n.id)"
            @dragstart="n.kind === 'server' && dragStart($event, { type: 'server', key: n.serverKey ?? '' })"
            @dragover="(n.kind === 'path' || n.kind === 'domain') && allow($event)"
            @drop="n.kind === 'path' ? dropOnPath($event, n.pathKey) : n.kind === 'domain' ? dropOnDomain($event) : undefined"
          >
            <template v-if="n.kind === 'visitors'">
              <div class="title">👥 {{ t('map.visitors') }}</div>
            </template>
            <template v-else-if="n.kind === 'domain'">
              <div class="title mono">{{ host }}</div>
              <div class="sub" :class="https ? 'ok' : 'warn'">
                {{ https ? '🔒 ' + (httpsOnly ? t('sites.https.only') : t('sites.https.on')) : '⚠ ' + t('sites.https.off') }}
              </div>
            </template>
            <template v-else-if="n.kind === 'path'">
              <div class="title mono">{{ pathOf(n.pathKey)?.prefix || '?' }}</div>
              <div class="sub">
                <span v-if="healthOf(n.pathKey)" :class="`h-${healthOf(n.pathKey)!.health}`">● {{ t(`map.health.${healthOf(n.pathKey)!.health}`) }}</span>
                <span v-if="pathOf(n.pathKey)?.websocket"> · WS</span>
                <span v-if="pathOf(n.pathKey)?.stripPrefix"> · ✂</span>
              </div>
            </template>
            <template v-else>
              <div class="title mono">
                {{ pathOf(n.pathKey)?.poolId ? pathOf(n.pathKey)?.poolName : serverOf(n.pathKey, n.serverKey)?.url || '…' }}
              </div>
              <div class="sub">
                <span v-if="blocked.includes(n.serverKey ?? '')" class="warn">⛔ {{ t('map.blocked') }}</span>
                <span v-else-if="pathOf(n.pathKey)?.poolKind === 'swarm'">Swarm</span>
              </div>
            </template>
          </div>
        </template>
        <div v-if="!draft.paths.length" class="node empty" :style="{ left: `${(domainNode?.x ?? 0) + 220}px`, top: `${domainNode?.y ?? 0}px` }">
          {{ t('map.drop_here') }}
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.sitemap-scroll {
  overflow-x: auto;
  max-width: 100%;
}
.sitemap {
  position: relative;
  transform-origin: top left;
}
svg {
  position: absolute;
  inset: 0;
}
.edge {
  fill: none;
  stroke: var(--border, #c9cfd8);
  stroke-width: 2;
}
.edge.secure {
  stroke: var(--ok, #1f8a4c);
}
.node {
  position: absolute;
  box-sizing: border-box;
  border: 1px solid var(--border, #c9cfd8);
  border-radius: 8px;
  background: var(--panel, #fff);
  padding: 6px 10px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  overflow: hidden;
  font-size: 13px;
}
.node[role='button'] {
  cursor: pointer;
}
.node[draggable='true'] {
  cursor: grab;
}
.node.visitors {
  background: transparent;
  border-style: dashed;
}
.node.domain {
  border-width: 2px;
}
.node.selected {
  outline: 3px solid var(--accent, #2f6fde);
}
.node.blocked {
  border-color: var(--bad, #c0392b);
}
.node.empty {
  border-style: dashed;
  color: var(--muted, #6b7280);
  width: 168px;
  height: 56px;
}
.title {
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.sub {
  font-size: 12px;
  color: var(--muted, #6b7280);
}
.ok,
.h-healthy {
  color: var(--ok, #1f8a4c);
}
.warn,
.h-degraded {
  color: var(--warn, #b7791f);
}
.h-down {
  color: var(--bad, #c0392b);
}
</style>
