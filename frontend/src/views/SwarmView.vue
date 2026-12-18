<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, errorText, type S } from '../api/client'
import { can, session } from '../session'
import { useLive } from '../live'
import { ago, dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SimBadge from '../components/SimBadge.vue'

type Quorum = { managers: number; majority: number; reachable: number; status: string; mutation_allowed: boolean; message: string }

const router = useRouter()
const clusters = ref<S['Cluster'][]>([])
const selected = ref<string>('')
const tab = ref<'nodes' | 'services' | 'agents'>('services')
const nodes = ref<S['Listing_Node'] | null>(null)
const services = ref<S['Listing_Service'] | null>(null)
const identities = ref<S['Identity'][]>([])
const service = ref<S['ServiceDetail'] | null>(null)
const drain = ref<{ node: S['Node']; res: S['DrainPreviewResponse'] } | null>(null)
const token = ref<S['EnrollmentToken'] | null>(null)
const error = ref<string | null>(null)
const ops = reactive({ replicas: 1, image: '', tokenKind: 'agent', ttl: 30, managerRef: '', routeHost: '', routePort: 80, endpointMode: 'vip' })
const notice = ref<string | null>(null)
const newCluster = reactive({ name: '', environment: 'development', simulated: session.me?.profile === 'demo' })

const cluster = computed(() => clusters.value.find((c) => c.id === selected.value) ?? null)
const quorum = computed(() => (cluster.value?.quorum ?? null) as unknown as Quorum | null)

async function load() {
  error.value = null
  try {
    clusters.value = (await api.get<S['Cluster'][]>('/api/v1/clusters')).data
    if (!selected.value && clusters.value.length) selected.value = clusters.value[0]?.id ?? ''
    if (selected.value) await loadCluster()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function loadCluster() {
  const id = selected.value
  const [n, s] = await Promise.all([
    api.get<S['Listing_Node']>(`/api/v1/clusters/${id}/nodes`),
    api.get<S['Listing_Service']>(`/api/v1/clusters/${id}/services`),
  ])
  nodes.value = n.data
  services.value = s.data
  identities.value = can('enroll_agents') ? (await api.get<S['Identity'][]>(`/api/v1/clusters/${id}/identities`)).data : []
  if (service.value) await openService(service.value.id)
}
onMounted(load)
useLive(['inventory', 'clusters', 'changes'], load)

async function createCluster() {
  try {
    await api.post('/api/v1/clusters', { name: newCluster.name, environment: newCluster.environment, simulated: newCluster.simulated })
    newCluster.name = ''
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function openService(id: string) {
  service.value = (await api.get<S['ServiceDetail']>(`/api/v1/services/${id}`)).data
  ops.replicas = service.value.replicas ?? 1
  ops.image = service.value.image
}

const servicePorts = computed(() => {
  const ports = (service.value?.published_ports ?? []) as unknown as { target_port: number; published_port: number }[]
  return Array.isArray(ports) ? ports : []
})

async function routeService() {
  if (!service.value) return
  error.value = null
  notice.value = null
  try {
    const pool = await api.post<S['Pool']>('/api/v1/pools', {
      name: `${service.value.name}-${ops.routePort}`,
      kind: 'swarm',
      service_id: service.value.id,
      service_port: ops.routePort,
      endpoint_mode: ops.endpointMode,
    })
    await api.post('/api/v1/routes', { host: ops.routeHost, prefix: '/', pool_id: pool.data.id })
    notice.value = `Draft route ${ops.routeHost} → ${service.value.name}:${ops.routePort} created. Review and publish it from Routes; publish is blocked if the proxy has no network path to the service.`
  } catch (e) {
    error.value = errorText(e)
  }
}

async function propose(body: Record<string, unknown>) {
  error.value = null
  try {
    const ch = await api.post<S['Change']>('/api/v1/changes', body)
    await router.push(`/changes/${ch.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}

async function previewDrain(n: S['Node']) {
  error.value = null
  try {
    drain.value = { node: n, res: (await api.get<S['DrainPreviewResponse']>(`/api/v1/nodes/${n.id}/drain-preview`)).data }
  } catch (e) {
    error.value = errorText(e)
  }
}

async function createToken() {
  error.value = null
  try {
    token.value = (await api.post<S['EnrollmentToken']>(`/api/v1/clusters/${selected.value}/enrollment-tokens`, { kind: ops.tokenKind, ttl_minutes: ops.ttl })).data
  } catch (e) {
    error.value = errorText(e)
  }
}

async function revoke(i: S['Identity']) {
  if (!confirm(`Revoke ${i.name}? Its certificate stops working immediately.`)) return
  try {
    await api.post(`/api/v1/identities/${i.id}/revoke`)
    await loadCluster()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function approveManager() {
  try {
    await api.post(`/api/v1/clusters/${selected.value}/approved-managers`, { node_ref: ops.managerRef })
    ops.managerRef = ''
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Swarm</h1>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice" data-testid="notice">{{ notice }}</div>
  <div class="row" style="margin-bottom: 12px">
    <label>Cluster
      <select v-model="selected" data-testid="cluster-select" @change="service = null; loadCluster()">
        <option v-for="c in clusters" :key="c.id" :value="c.id">{{ c.name }} ({{ c.environment }})</option>
      </select>
    </label>
    <form v-if="can('manage_system')" class="row" @submit.prevent="createCluster">
      <label>New cluster <input v-model="newCluster.name" name="cluster_name" required /></label>
      <label>Environment <select v-model="newCluster.environment" name="cluster_env"><option>development</option><option>production</option></select></label>
      <label v-if="session.me?.profile === 'demo'" class="inline"><input v-model="newCluster.simulated" type="checkbox" name="simulated" /> simulated fixture</label>
      <button type="submit" class="secondary" data-testid="register-cluster">Register</button>
    </form>
  </div>
  <p v-if="!clusters.length" class="muted">No clusters registered. Register one, create an enrollment token and start an agent against a disposable Swarm.</p>

  <template v-if="cluster">
    <div class="grid" style="margin-bottom: 16px">
      <div class="stat"><div class="muted small">Inventory</div><StatusBadge :state="cluster.freshness" /> <SimBadge :simulated="cluster.simulated" /><div class="small">synced {{ ago(cluster.last_sync_at) }}</div></div>
      <div class="stat" data-testid="quorum"><div class="muted small">Manager quorum</div><StatusBadge :state="quorum?.status" /><div class="small">{{ quorum?.reachable }}/{{ quorum?.managers }} reachable · {{ quorum?.message }}</div></div>
      <div class="stat"><div class="muted small">Nodes / services</div><div class="value">{{ cluster.nodes }} / {{ cluster.services }}</div></div>
      <div class="stat"><div class="muted small">Agents online</div><div class="value">{{ cluster.agents_online }}</div><div class="small">max replicas {{ cluster.max_replicas }}</div></div>
    </div>
    <div v-if="cluster.freshness !== 'fresh'" class="error">Inventory is {{ cluster.freshness }}: values shown are last known, and mutations are blocked until the agent reports again.</div>

    <div class="tabs">
      <button :class="{ active: tab === 'services' }" @click="tab = 'services'">Services</button>
      <button :class="{ active: tab === 'nodes' }" @click="tab = 'nodes'">Nodes</button>
      <button v-if="can('enroll_agents')" :class="{ active: tab === 'agents' }" @click="tab = 'agents'">Agents & enrollment</button>
    </div>

    <template v-if="tab === 'services' && services">
      <table data-testid="services-table">
        <thead><tr><th>Name</th><th>Image</th><th>Mode</th><th>Tasks</th><th>Update</th><th>Seen</th></tr></thead>
        <tbody>
          <tr v-for="s in services.items" :key="s.id" class="clickable" @click="openService(s.id)">
            <td>{{ s.name }} <SimBadge :simulated="services.simulated" /></td>
            <td class="mono">{{ s.image }}</td>
            <td>{{ s.mode }}</td>
            <td>{{ s.running_tasks }}/{{ s.replicas ?? '—' }}</td>
            <td><StatusBadge v-if="s.update_state" :state="s.update_state" /></td>
            <td>{{ ago(s.last_seen_at) }}</td>
          </tr>
        </tbody>
      </table>

      <div v-if="service" class="panel" data-testid="service-detail">
        <h2>{{ service.name }} <SimBadge :simulated="service.simulated" /></h2>
        <div class="small">spec version {{ service.spec_version }} · previous image <span class="mono">{{ service.previous_image ?? 'none' }}</span></div>
        <div v-if="service.update_message" class="small">{{ service.update_message }}</div>
        <div class="row" style="margin: 12px 0">
          <form v-if="can('scale_service') && service.mode === 'replicated'" class="row" @submit.prevent="propose({ kind: 'scale', service_id: service.id, replicas: ops.replicas, expected_version: service.spec_version })">
            <label>Replicas <input v-model.number="ops.replicas" type="number" min="0" :max="cluster.max_replicas" data-testid="replicas" /></label>
            <button type="submit" data-testid="propose-scale">Propose scale</button>
          </form>
          <form v-if="can('update_service')" class="row" @submit.prevent="propose({ kind: 'service_update', service_id: service.id, image: ops.image, expected_version: service.spec_version })">
            <label>Image (pinned digest) <input v-model="ops.image" size="50" /></label>
            <button type="submit">Propose image update</button>
          </form>
          <button v-if="can('update_service') && service.previous_image" class="secondary" @click="propose({ kind: 'service_rollback', service_id: service.id, expected_version: service.spec_version })">
            Propose rollback
          </button>
        </div>
        <form v-if="can('save_route_draft')" class="row" style="margin-bottom: 12px" data-testid="route-service" @submit.prevent="routeService">
          <label>Route host <input v-model="ops.routeHost" name="route_host" placeholder="app.example.test" required /></label>
          <label>Service port <input v-model.number="ops.routePort" name="route_port" type="number" min="1" max="65535" list="svc-ports" /></label>
          <datalist id="svc-ports"><option v-for="p in servicePorts" :key="p.target_port" :value="p.target_port" /></datalist>
          <label>Endpoint <select v-model="ops.endpointMode"><option value="vip">service VIP (shared overlay)</option><option value="published">approved published port</option></select></label>
          <button type="submit" class="secondary">Create draft route</button>
        </form>
        <h3>Tasks</h3>
        <table>
          <thead><tr><th>Slot</th><th>Node</th><th>State</th><th>Desired</th><th>Image</th><th>Message</th></tr></thead>
          <tbody>
            <tr v-for="t in service.tasks" :key="t.id">
              <td>{{ t.slot ?? '—' }}</td><td>{{ t.node_hostname ?? '—' }}</td><td><StatusBadge :state="t.state" /></td><td>{{ t.desired_state }}</td>
              <td class="mono">{{ t.image }}</td><td class="small">{{ t.error ?? t.message }}</td>
            </tr>
          </tbody>
        </table>
        <h3>History</h3>
        <ul class="small"><li v-for="(h, i) in service.history" :key="i">{{ JSON.stringify(h) }}</li></ul>
      </div>
    </template>

    <template v-if="tab === 'nodes' && nodes">
      <table data-testid="nodes-table">
        <thead><tr><th>Hostname</th><th>Role</th><th>State</th><th>Availability</th><th>Tasks</th><th>Engine</th><th></th></tr></thead>
        <tbody>
          <tr v-for="n in nodes.items" :key="n.id">
            <td>{{ n.hostname }} <span v-if="n.leader" class="badge ok">leader</span> <SimBadge :simulated="nodes.simulated" /></td>
            <td>{{ n.role }}<span v-if="n.manager_reachability" class="small"> ({{ n.manager_reachability }})</span></td>
            <td><StatusBadge :state="n.state" /></td>
            <td>{{ n.availability }}</td>
            <td>{{ n.running_tasks }}</td>
            <td class="small">{{ n.engine_version }}</td>
            <td>
              <button v-if="can('request_drain') && n.role === 'worker' && n.availability === 'active'" class="secondary" :data-testid="`drain-${n.hostname}`" @click="previewDrain(n)">Drain…</button>
              <button v-if="can('request_drain') && n.availability !== 'active'" class="secondary" @click="propose({ kind: 'node_activate', node_id: n.id, expected_version: n.spec_version })">Propose activate</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="drain" class="panel" data-testid="drain-preview">
        <h2>Drain preview: {{ drain.node.hostname }} <span class="badge unknown">{{ drain.res.verification }}</span></h2>
        <div v-if="drain.res.error" class="error">{{ drain.res.error }}</div>
        <pre>{{ JSON.stringify(drain.res.preview, null, 2) }}</pre>
        <button v-if="drain.res.allowed" data-testid="propose-drain" @click="propose({ kind: 'drain', node_id: drain.node.id, expected_version: drain.node.spec_version })">Propose drain</button>
      </div>
    </template>

    <template v-if="tab === 'agents'">
      <div class="panel">
        <h2>Enrollment token</h2>
        <form class="row" @submit.prevent="createToken">
          <label>For <select v-model="ops.tokenKind"><option value="agent">Swarm agent</option><option value="collector">Falco collector</option></select></label>
          <label>Valid for (minutes) <input v-model.number="ops.ttl" type="number" min="5" max="1440" /></label>
          <button type="submit" data-testid="create-token">Create single-use token</button>
        </form>
        <div v-if="token" class="stack" data-testid="token">
          <p class="notice">Copy now: the token is shown once and expires {{ dt(token.expires_at) }}. Pin the CA below on the agent host.</p>
          <div class="mono">{{ token.token }}</div>
          <label>Controller CA (PEM) <textarea readonly rows="6" :value="token.ca_pem" /></label>
        </div>
      </div>
      <div class="panel">
        <h2>Approved manager nodes</h2>
        <p class="muted small">Agents only accept manager status for nodes approved here (hostname or node ID).</p>
        <form class="row" @submit.prevent="approveManager">
          <input v-model="ops.managerRef" placeholder="manager-1" required />
          <button type="submit" class="secondary">Approve manager</button>
        </form>
      </div>
      <table data-testid="identities-table">
        <thead><tr><th>Name</th><th>Kind</th><th>Fingerprint</th><th>Last seen</th><th>Status</th><th></th></tr></thead>
        <tbody>
          <tr v-for="i in identities" :key="i.id">
            <td>{{ i.name }}</td><td>{{ i.kind }}</td><td class="mono">{{ i.certificate_fingerprint.slice(0, 23) }}…</td><td>{{ ago(i.last_seen_at) }}</td>
            <td><span v-if="i.revoked_at" class="badge bad">revoked</span><span v-else class="badge ok">active</span></td>
            <td><button v-if="!i.revoked_at" class="danger" @click="revoke(i)">Revoke</button></td>
          </tr>
          <tr v-if="!identities.length"><td colspan="6" class="muted">No enrolled identities.</td></tr>
        </tbody>
      </table>
    </template>
  </template>
</template>
