<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, errorText, qs, type S } from '../api/client'
import { can, session } from '../session'
import { useLive } from '../live'
import { ago, dt, duration } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SimBadge from '../components/SimBadge.vue'

const router = useRouter()
const tab = ref<'alerts' | 'events' | 'rules' | 'sources'>('alerts')
const alerts = ref<S['Alert'][]>([])
const alert = ref<S['AlertDetail'] | null>(null)
const events = ref<S['Event'][]>([])
const nextCursor = ref<string | null>(null)
const rules = ref<S['Rule'][]>([])
const metrics = ref<S['SocMetrics'] | null>(null)
const error = ref<string | null>(null)
const af = reactive({ status: 'open', severity: '' })
const ef = reactive({ from: '', to: '', q: '', kind: '', source: '', severity: '', request_id: '', include_simulated: session.me?.profile === 'demo' })

async function loadAlerts() {
  alerts.value = (await api.get<S['Alert'][]>(`/api/v1/alerts${qs({ status: af.status, severity: af.severity })}`)).data
}
// datetime-local inputs are interpreted as UTC, as the search is defined in UTC.
const utc = (v: string) => (v ? `${v}:00Z` : null)

async function loadEvents(more = false) {
  const page = (
    await api.get<S['Page_Event']>(
      `/api/v1/events${qs({ from: utc(ef.from), to: utc(ef.to), q: ef.q, kind: ef.kind, source: ef.source, severity: ef.severity, request_id: ef.request_id, include_simulated: ef.include_simulated, cursor: more ? nextCursor.value : null, limit: 100 })}`,
    )
  ).data
  events.value = more ? [...events.value, ...page.items] : page.items
  nextCursor.value = page.next_cursor ?? null
}
async function load() {
  error.value = null
  try {
    const [r, m] = await Promise.all([api.get<S['Rule'][]>('/api/v1/rules'), api.get<S['SocMetrics']>('/api/v1/soc/metrics')])
    rules.value = r.data
    metrics.value = m.data
    await loadAlerts()
    if (tab.value === 'events') await loadEvents()
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['alerts', 'events', 'deliveries'], load)

async function openAlert(a: S['Alert']) {
  alert.value = (await api.get<S['AlertDetail']>(`/api/v1/alerts/${a.id}`)).data
}

async function updateAlert(patch: Record<string, unknown>) {
  if (!alert.value) return
  try {
    await api.patch(`/api/v1/alerts/${alert.value.id}`, patch)
    await openAlert(alert.value)
    await loadAlerts()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function openIncident() {
  if (!alert.value) return
  try {
    const inc = await api.post<S['Incident']>('/api/v1/incidents', { title: alert.value.title, severity: alert.value.severity, alert_ids: [alert.value.id] })
    await router.push(`/incidents/${inc.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}

async function demoEvents() {
  try {
    await api.post('/api/v1/demo/events')
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Security</h1>
  <ErrorBanner :error="error" />
  <div v-if="metrics" class="grid" style="margin-bottom: 16px" data-testid="soc-metrics">
    <div class="stat">
      <div class="muted small">Open alerts</div><div class="value">{{ metrics.open_alerts }}</div>
      <div class="small">{{ Object.entries(metrics.open_by_severity).map(([k, v]) => `${v} ${k}`).join(' · ') }}</div>
    </div>
    <div class="stat"><div class="muted small">Events (1h)</div><div class="value">{{ metrics.events_last_hour }}</div><div class="small">{{ metrics.late_events_last_hour }} late</div></div>
    <div class="stat"><div class="muted small">Detection latency p95</div><div class="value">{{ metrics.detection_latency_p95_secs != null ? `${metrics.detection_latency_p95_secs.toFixed(1)}s` : '—' }}</div></div>
    <div class="stat"><div class="muted small">Ingest lag p95</div><div class="value">{{ metrics.ingest_lag_p95_secs != null ? `${metrics.ingest_lag_p95_secs.toFixed(1)}s` : '—' }}</div></div>
    <div class="stat" data-testid="ttr">
      <div class="muted small">Time to resolution (30 days)</div>
      <div class="value">{{ metrics.resolution_p50_secs != null ? duration(metrics.resolution_p50_secs) : '—' }}</div>
      <div class="small">p95 {{ metrics.resolution_p95_secs != null ? duration(metrics.resolution_p95_secs) : '—' }} · {{ metrics.resolved_incidents_30d }} resolved</div>
    </div>
    <div class="stat"><div class="muted small">Coverage gaps</div><div class="value" :class="{ 'diff-remove': metrics.coverage_gaps > 0 }">{{ metrics.coverage_gaps }}</div></div>
    <div class="stat"><div class="muted small">Notifications</div><div class="value">{{ metrics.pending_deliveries }}</div><div class="small">{{ metrics.exhausted_deliveries }} exhausted</div></div>
  </div>
  <button v-if="session.me?.profile === 'demo'" class="secondary" data-testid="demo-events" style="margin-bottom: 12px" @click="demoEvents">Generate simulated events (demo)</button>

  <div class="tabs">
    <button :class="{ active: tab === 'alerts' }" @click="tab = 'alerts'">Alerts</button>
    <button :class="{ active: tab === 'events' }" @click="tab = 'events'; loadEvents()">Event search</button>
    <button :class="{ active: tab === 'rules' }" @click="tab = 'rules'">Rules</button>
    <button :class="{ active: tab === 'sources' }" @click="tab = 'sources'">Sources</button>
  </div>

  <template v-if="tab === 'alerts'">
    <div class="row" style="margin-bottom: 8px">
      <label>Status <select v-model="af.status" @change="loadAlerts"><option value="">all</option><option>open</option><option>acknowledged</option><option>closed</option></select></label>
      <label>Severity <select v-model="af.severity" @change="loadAlerts"><option value="">all</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
    </div>
    <table data-testid="alerts-table">
      <thead><tr><th>Severity</th><th>Title</th><th>Rule</th><th>Entity</th><th>Count</th><th>Last seen</th><th>Status</th></tr></thead>
      <tbody>
        <tr v-for="a in alerts" :key="a.id" class="clickable" @click="openAlert(a)">
          <td><StatusBadge :state="a.severity" /></td>
          <td>{{ a.title }} <SimBadge :simulated="a.simulated" /></td>
          <td>{{ a.rule_id }} v{{ a.rule_version }}</td>
          <td class="mono">{{ a.entity }}</td>
          <td>{{ a.count }}</td>
          <td :title="dt(a.last_seen)">{{ ago(a.last_seen) }}</td>
          <td><StatusBadge :state="a.status" /></td>
        </tr>
        <tr v-if="!alerts.length"><td colspan="7" class="muted">No alerts match.</td></tr>
      </tbody>
    </table>
    <div v-if="alert" class="panel" data-testid="alert-detail">
      <h2>{{ alert.title }} <SimBadge :simulated="alert.simulated" /></h2>
      <div class="small">First seen {{ dt(alert.first_seen) }} · detected {{ dt(alert.detected_at) }}<span v-if="alert.detection_latency_secs != null"> ({{ alert.detection_latency_secs.toFixed(1) }}s after earliest event)</span></div>
      <div v-if="alert.notifications_suppressed" class="small muted">Notifications suppressed.</div>
      <div v-if="can('manage_incidents')" class="row" style="margin: 12px 0">
        <button v-if="alert.status === 'open'" data-testid="ack" @click="updateAlert({ status: 'acknowledged' })">Acknowledge</button>
        <button v-if="alert.status !== 'closed'" class="secondary" @click="updateAlert({ status: 'closed' })">Close</button>
        <button class="secondary" @click="updateAlert({ notifications_suppressed: !alert.notifications_suppressed })">{{ alert.notifications_suppressed ? 'Resume' : 'Suppress' }} notifications</button>
        <button data-testid="open-incident" @click="openIncident">Open incident</button>
      </div>
      <div v-if="alert.incidents.length" class="small">Linked incidents: <RouterLink v-for="i in alert.incidents" :key="i" :to="`/incidents/${i}`">{{ i.slice(0, 8) }} </RouterLink></div>
      <h3>Evidence (redacted)</h3>
      <table>
        <thead><tr><th>Observed</th><th>Kind</th><th>Source</th><th>Attributes</th></tr></thead>
        <tbody>
          <tr v-for="e in alert.evidence" :key="e.id">
            <td>{{ dt(e.observed_at) }}<span v-if="e.late" class="badge warn">late</span></td><td>{{ e.kind }}</td><td>{{ e.source }}</td>
            <td><pre>{{ JSON.stringify(e.attributes, null, 2) }}</pre></td>
          </tr>
        </tbody>
      </table>
    </div>
  </template>

  <template v-if="tab === 'events'">
    <form class="row" style="margin-bottom: 8px" @submit.prevent="loadEvents()">
      <label>From (UTC) <input v-model="ef.from" type="datetime-local" name="from" /></label>
      <label>To (UTC) <input v-model="ef.to" type="datetime-local" name="to" /></label>
      <label>Text <input v-model="ef.q" name="q" /></label>
      <label>Kind <input v-model="ef.kind" /></label>
      <label>Source <input v-model="ef.source" /></label>
      <label>Severity <input v-model="ef.severity" size="8" /></label>
      <label>Request ID <input v-model="ef.request_id" /></label>
      <label class="inline"><input v-model="ef.include_simulated" type="checkbox" /> include simulated</label>
      <button type="submit" data-testid="search-events">Search</button>
    </form>
    <table data-testid="events-table">
      <thead><tr><th>Observed</th><th>Kind</th><th>Severity</th><th>Source</th><th>Node</th><th>Attributes</th></tr></thead>
      <tbody>
        <tr v-for="e in events" :key="e.id">
          <td>{{ dt(e.observed_at) }} <SimBadge :simulated="e.simulated" /></td><td>{{ e.kind }}</td><td><StatusBadge :state="e.severity" /></td>
          <td class="small">{{ e.source }}</td><td>{{ e.node ?? '—' }}</td><td><pre>{{ JSON.stringify(e.attributes) }}</pre></td>
        </tr>
        <tr v-if="!events.length"><td colspan="6" class="muted">No events match the filters in the search window.</td></tr>
      </tbody>
    </table>
    <button v-if="nextCursor" class="secondary" @click="loadEvents(true)">Load more</button>
  </template>

  <table v-if="tab === 'rules'" data-testid="rules-table">
    <thead><tr><th>ID</th><th>Title</th><th>Condition</th><th>Severity</th><th>Action</th><th>Open</th></tr></thead>
    <tbody>
      <tr v-for="r in rules" :key="r.id">
        <td>{{ r.id }} v{{ r.version }}</td><td>{{ r.title }}</td><td class="small">{{ r.condition }}</td><td><StatusBadge :state="r.severity" /></td><td class="small">{{ r.action }}</td><td>{{ r.open_alerts }}</td>
      </tr>
    </tbody>
  </table>

  <table v-if="tab === 'sources' && metrics" data-testid="sources-table">
    <thead><tr><th>Source</th><th>Kind</th><th>Node</th><th>Last seen</th><th>Dropped</th><th>Spool</th><th>Coverage</th></tr></thead>
    <tbody>
      <tr v-for="s in metrics.sources" :key="s.source_id">
        <td class="mono">{{ s.source_id }}</td><td>{{ s.kind }}</td><td>{{ s.node ?? '—' }}</td><td>{{ ago(s.last_seen_at) }}</td>
        <td>{{ s.dropped_total }}</td><td>{{ (s.spool_bytes / 1048576).toFixed(1) }} MiB</td>
        <td><span v-if="s.gap_open" class="badge bad">gap open</span><span v-else class="badge ok">reporting</span></td>
      </tr>
      <tr v-if="!metrics.sources.length"><td colspan="7" class="muted">No telemetry sources have reported.</td></tr>
    </tbody>
  </table>
</template>
