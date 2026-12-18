<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, errorText, type S } from '../api/client'
import { ago } from '../format'
import { useLive } from '../live'
import StatusBadge from '../components/StatusBadge.vue'
import SimBadge from '../components/SimBadge.vue'
import ErrorBanner from '../components/ErrorBanner.vue'
import TopologyGraph from '../components/TopologyGraph.vue'
import { can } from '../session'

const ov = ref<S['Overview'] | null>(null)
const topo = ref<S['Topology'] | null>(null)
const error = ref<string | null>(null)

async function load() {
  try {
    ov.value = (await api.get<S['Overview']>('/api/v1/overview')).data
    if (can('view_routes')) topo.value = (await api.get<S['Topology']>('/api/v1/topology')).data
    error.value = null
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['overview', 'gateways', 'inventory', 'alerts', 'changes'], load)
</script>

<template>
  <h1>Overview</h1>
  <ErrorBanner :error="error" />
  <template v-if="ov">
    <div class="grid">
      <div v-for="g in ov.gateways" :key="g.id" class="stat" data-testid="gateway-card">
        <div class="muted small">Gateway {{ g.name }} · {{ g.environment }}</div>
        <div class="value">rev {{ g.active_revision }}</div>
        <div>Proxy <StatusBadge :state="g.proxy_state" /> Sync <StatusBadge :state="g.sync_state" /></div>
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
    <p v-else class="muted">No routes yet.</p>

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

    <template v-if="topo && topo.nodes.length">
      <h2>Topology</h2>
      <div class="panel"><TopologyGraph :topology="topo" /></div>
    </template>
  </template>
</template>
