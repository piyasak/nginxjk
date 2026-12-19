<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, errorText, type S } from '../api/client'
import { ago } from '../format'
import { useLive } from '../live'
import StatusBadge from '../components/StatusBadge.vue'
import SimBadge from '../components/SimBadge.vue'
import ErrorBanner from '../components/ErrorBanner.vue'
import TopologyGraph from '../components/TopologyGraph.vue'
import FirstRunChecklist from '../components/FirstRunChecklist.vue'
import { can } from '../session'

const ov = ref<S['Overview'] | null>(null)
const topo = ref<S['Topology'] | null>(null)
const pools = ref<S['Pool'][] | null>(null)
const error = ref<string | null>(null)

async function load() {
  try {
    ov.value = (await api.get<S['Overview']>('/api/v1/overview')).data
    if (can('view_routes')) {
      topo.value = (await api.get<S['Topology']>('/api/v1/topology')).data
      // Only the first-run checklist needs pools, and only before the first route serves traffic.
      const fresh = ov.value.gateways.some((g) => g.active_revision === 0) || !ov.value.routes.some((r) => r.requests_15m > 0)
      pools.value = fresh ? (await api.get<S['Pool'][]>('/api/v1/pools')).data : null
    }
    error.value = null
  } catch (e) {
    error.value = errorText(e)
  }
}
// Before the first publish the proxy has no snapshot and reports not ready; that is the
// expected state, so draw the gateway as unknown rather than down (UX-01 H2).
const topoView = computed(() => {
  const t = topo.value
  const unpublished = ov.value?.gateways.every((g) => g.active_revision === 0) ?? false
  if (!t || !unpublished) return t
  return { ...t, nodes: t.nodes.map((n) => (n.kind === 'gateway' && n.status === 'down' ? { ...n, status: 'unknown' } : n)) }
})
onMounted(load)
useLive(['overview', 'gateways', 'inventory', 'alerts', 'changes', 'pools'], load)
</script>

<template>
  <h1>Overview</h1>
  <ErrorBanner :error="error" />
  <template v-if="ov">
    <div class="grid">
      <div v-for="g in ov.gateways" :key="g.id" class="stat" data-testid="gateway-card">
        <div class="muted small">Gateway {{ g.name }} · {{ g.environment }}</div>
        <div class="value">rev {{ g.active_revision }}</div>
        <div>
          Proxy
          <span
            v-if="g.active_revision === 0 && g.proxy_state === 'not_ready'"
            class="badge unknown"
            title="The proxy answers 503 until a revision is published. Nothing is wrong."
            data-testid="proxy-awaiting"
          >waiting for first publish</span>
          <StatusBadge v-else :state="g.proxy_state" />
          Sync <StatusBadge :state="g.sync_state" />
        </div>
        <div class="muted small">observed {{ ago(g.observed_at) }}</div>
      </div>
      <div class="stat">
        <div class="muted small">Open alerts</div>
        <div class="value">{{ ov.open_alerts ?? '—' }}</div>
      </div>
      <div class="stat">
        <div class="muted small">Open incidents</div>
        <div class="value">{{ ov.open_incidents ?? '—' }}</div>
      </div>
      <div class="stat">
        <div class="muted small">Pending changes</div>
        <div class="value">{{ ov.pending_changes }}</div>
      </div>
      <div class="stat">
        <div class="muted small">Certificates expiring ≤ 30 days</div>
        <div class="value">{{ ov.expiring_certificates }}</div>
      </div>
    </div>

    <FirstRunChecklist
      v-if="ov.gateways[0]"
      :gateway="ov.gateways[0]"
      :routes="ov.routes"
      :pools="pools"
      :pending-changes="ov.pending_changes"
    />
    <p v-if="!can('save_route_draft') && ov.gateways.every((g) => g.active_revision === 0)" class="muted">
      Nothing is published yet. A developer or administrator sets up routes.
    </p>

    <h2>Routes</h2>
    <table v-if="ov.routes.length">
      <thead><tr><th>Host / prefix</th><th>Pool</th><th>Published</th><th>Targets</th><th>Requests 15m</th><th>5xx</th><th>p95</th><th>Health</th></tr></thead>
      <tbody>
        <tr v-for="r in ov.routes" :key="r.route_id">
          <td class="mono">{{ r.host }}{{ r.prefix }}</td>
          <td>{{ r.pool_name }}</td>
          <td>{{ r.published ? 'yes' : 'draft only' }}</td>
          <td>{{ r.healthy_targets ?? '?' }} / {{ r.total_targets ?? '?' }}</td>
          <td>{{ r.requests_15m }}</td>
          <td>{{ r.errors_5xx_15m }}</td>
          <td>{{ r.p95_ms_15m != null ? `${r.p95_ms_15m} ms` : '—' }}</td>
          <td><StatusBadge :state="r.health" /></td>
        </tr>
      </tbody>
    </table>
    <p v-else class="muted">No routes yet. <router-link v-if="can('save_route_draft')" to="/routes">Create a route</router-link></p>

    <h2>Clusters</h2>
    <table v-if="ov.clusters.length">
      <thead><tr><th>Name</th><th>Inventory</th><th>Quorum</th><th>Nodes</th><th>Services</th></tr></thead>
      <tbody>
        <tr v-for="c in ov.clusters" :key="c.id">
          <td>{{ c.name }} <SimBadge :simulated="c.simulated" /></td>
          <td><StatusBadge :state="c.freshness" /></td>
          <td><StatusBadge :state="c.quorum" /></td>
          <td>{{ c.nodes }}</td>
          <td>{{ c.services }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="muted">No clusters enrolled.</p>

    <template v-if="topoView && topoView.nodes.length > 1">
      <h2>Topology</h2>
      <div class="panel"><TopologyGraph :topology="topoView" /></div>
    </template>
  </template>
</template>
