<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, errorText, type S } from '../api/client'
import { can } from '../session'
import { useLive } from '../live'
import ErrorBanner from '../components/ErrorBanner.vue'
import NetworkWarnings, { type BlockedTarget } from '../components/NetworkWarnings.vue'

const pools = ref<S['Pool'][]>([])
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const probe = ref<S['ProbeResult'] | null>(null)
const form = reactive({ name: '', kind: 'static', targets: '', service_id: '', service_port: 80, tls: false, tls_server_name: '', health_path: '/healthz', health_enabled: true })

async function load() {
  try {
    pools.value = (await api.get<S['Pool'][]>('/api/v1/pools')).data
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['pools'], load)

const blocked = computed<BlockedTarget[]>(() => pools.value.flatMap((p) => (p.network_warnings ?? []).map((w) => ({ pool: p.name, ...w }))))
const blockedIn = (p: S['Pool']) => (p.network_warnings ?? []).length

const targetsOf = (p: S['Pool']) => (p.targets ?? []).map((t) => t.address).join(', ')

async function create() {
  error.value = null
  notice.value = null
  const body: Record<string, unknown> = { name: form.name, kind: form.kind, tls: form.tls, tls_server_name: form.tls_server_name || null }
  if (form.kind === 'static') {
    body.targets = form.targets.split(/[\s,]+/).filter(Boolean)
  } else {
    body.service_id = form.service_id
    body.service_port = form.service_port
  }
  body.health = { enabled: form.health_enabled, path: form.health_path, interval_ms: 5000, timeout_ms: 2000, healthy_threshold: 2, unhealthy_threshold: 3 }
  try {
    await api.post('/api/v1/pools', body)
    notice.value = `Pool ${form.name} saved as draft. It goes live with the next published revision.`
    form.name = ''
    form.targets = ''
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function runProbe(p: S['Pool']) {
  error.value = null
  try {
    probe.value = (await api.post<S['ProbeResult']>(`/api/v1/pools/${p.id}/probe`)).data
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Upstream pools</h1>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice">{{ notice }}</div>
  <NetworkWarnings :items="blocked" />
  <table data-testid="pools-table">
    <thead><tr><th>Name</th><th>Kind</th><th>Targets</th><th>Health check</th><th>TLS</th><th></th></tr></thead>
    <tbody>
      <tr v-for="p in pools" :key="p.id">
        <td>{{ p.name }}</td>
        <td>{{ p.kind }}<span v-if="p.service_id" class="small muted"> · service {{ p.service_id.slice(0, 8) }}:{{ p.service_port }}</span></td>
        <td>
          <span class="mono">{{ targetsOf(p) || '—' }}</span>
          <span v-if="blockedIn(p)" class="badge warn" :title="`${blockedIn(p)} target(s) outside approved networks`">network not approved</span>
        </td>
        <td class="small">{{ p.health?.enabled ? `${p.health.path} every ${p.health.interval_ms}ms` : 'disabled' }}</td>
        <td>{{ p.tls ? 'yes' : 'no' }}</td>
        <td><button v-if="can('probe_pool')" class="secondary" @click="runProbe(p)">Probe</button></td>
      </tr>
      <tr v-if="!pools.length"><td colspan="6" class="muted">No pools.</td></tr>
    </tbody>
  </table>

  <div v-if="probe" class="panel" data-testid="probe-result">
    <h2>Probe result <span class="badge unknown">{{ probe.verification }}</span></h2>
    <table>
      <thead><tr><th>Target</th><th>Resolved</th><th>Allowed</th><th>Reachable</th><th>Status</th><th>Latency</th><th>Reason</th></tr></thead>
      <tbody>
        <tr v-for="t in probe.targets" :key="t.address">
          <td class="mono">{{ t.address }}</td>
          <td class="mono">{{ t.resolved.join(', ') }}</td>
          <td>{{ t.allowed ? 'yes' : 'no' }}</td>
          <td>{{ t.reachable === null || t.reachable === undefined ? 'not tested' : t.reachable ? 'yes' : 'no' }}</td>
          <td>{{ t.status ?? '—' }}</td>
          <td>{{ t.latency_ms != null ? `${t.latency_ms} ms` : '—' }}</td>
          <td class="small">{{ t.reason ?? '' }}</td>
        </tr>
      </tbody>
    </table>
  </div>

  <div v-if="can('save_route_draft')" class="panel">
    <h2>New pool</h2>
    <form class="row" data-testid="pool-form" @submit.prevent="create">
      <label>Name <input v-model="form.name" name="pool_name" required /></label>
      <label>Kind <select v-model="form.kind"><option value="static">static targets</option><option value="swarm">Swarm service</option></select></label>
      <label v-if="form.kind === 'static'">Targets (host:port, comma separated) <input v-model="form.targets" name="targets" size="40" required /></label>
      <template v-else>
        <label>Service ID <input v-model="form.service_id" required /></label>
        <label>Port <input v-model.number="form.service_port" type="number" min="1" max="65535" /></label>
      </template>
      <label>Health path <input v-model="form.health_path" /></label>
      <label class="inline"><input v-model="form.health_enabled" type="checkbox" /> Active health checks</label>
      <label class="inline"><input v-model="form.tls" type="checkbox" /> TLS to upstream</label>
      <label v-if="form.tls">SNI <input v-model="form.tls_server_name" /></label>
      <button type="submit" data-testid="save-pool">Save pool draft</button>
    </form>
    <p class="muted small">
      Targets must resolve inside the gateway's approved networks (Settings → Gateway networks). A target outside them is flagged here as soon
      as you save.
    </p>
  </div>
</template>
