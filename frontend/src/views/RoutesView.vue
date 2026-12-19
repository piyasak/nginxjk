<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, errorText, type S } from '../api/client'
import { can } from '../session'
import { useLive } from '../live'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'
import DiffList from '../components/DiffList.vue'

const router = useRouter()
const routes = ref<S['Route'][]>([])
const pools = ref<S['Pool'][]>([])
const policies = ref<S['Policy'][]>([])
const certs = ref<S['CertificateView'][]>([])
const gateway = ref<S['Gateway'] | null>(null)
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const editing = ref<{ id: string | null; etag: string }>({ id: null, etag: '' })
const form = reactive({ host: '', prefix: '/', pool_id: '', policy_id: '', certificate_id: '', strip_prefix: false, websocket: false, force_https: false, enabled: true })
const sim = reactive({ route_id: '', host: '', path: '/', method: 'GET', source_ip: '203.0.113.10', forwarded_for: '', scheme: 'http' })
const simResult = ref<S['SimulationResponse'] | null>(null)
const revision = ref<S['Revision'] | null>(null)

const poolName = (id: string) => pools.value.find((p) => p.id === id)?.name ?? id.slice(0, 8)
const editable = computed(() => can('save_route_draft'))

async function load() {
  try {
    const [r, p, pol, c, g] = await Promise.all([
      api.get<S['Route'][]>('/api/v1/routes'),
      api.get<S['Pool'][]>('/api/v1/pools'),
      api.get<S['Policy'][]>('/api/v1/policies'),
      api.get<S['CertificateView'][]>('/api/v1/certificates'),
      api.get<S['Gateway'][]>('/api/v1/gateways'),
    ])
    routes.value = r.data
    pools.value = p.data
    policies.value = pol.data
    certs.value = c.data
    gateway.value = g.data[0] ?? null
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['routes', 'pools', 'gateways'], load)

function reset() {
  editing.value = { id: null, etag: '' }
  Object.assign(form, { host: '', prefix: '/', pool_id: pools.value[0]?.id ?? '', policy_id: '', certificate_id: '', strip_prefix: false, websocket: false, force_https: false, enabled: true })
}

async function edit(r: S['Route']) {
  const res = await api.get<S['Route']>(`/api/v1/routes/${r.id}`)
  editing.value = { id: r.id, etag: res.etag ?? '' }
  Object.assign(form, { host: r.host, prefix: r.prefix, pool_id: r.pool_id, policy_id: r.policy_id ?? '', certificate_id: r.certificate_id ?? '', strip_prefix: r.strip_prefix, websocket: r.websocket, force_https: r.force_https, enabled: r.enabled })
}

async function save() {
  error.value = null
  notice.value = null
  const body = { ...form, policy_id: form.policy_id || null, certificate_id: form.certificate_id || null }
  try {
    if (editing.value.id) {
      await api.patch(`/api/v1/routes/${editing.value.id}`, body, editing.value.etag)
      notice.value = 'Draft saved. Create a revision to review and publish it.'
    } else {
      await api.post('/api/v1/routes', body)
      notice.value = 'Route draft created. Create a revision to review and publish it.'
    }
    reset()
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function duplicate(r: S['Route']) {
  const host = prompt('Host for the copy', r.host)
  if (!host) return
  const prefix = prompt('Path prefix for the copy', r.prefix) ?? r.prefix
  error.value = null
  try {
    await api.post(`/api/v1/routes/${r.id}/duplicate`, { host, prefix })
    notice.value = `Draft copy created for ${host}${prefix}.`
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function archive(r: S['Route']) {
  const res = await api.get<S['Route']>(`/api/v1/routes/${r.id}`)
  try {
    await api.patch(`/api/v1/routes/${r.id}`, { archived: true }, res.etag ?? '')
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

async function simulate() {
  error.value = null
  try {
    const target = sim.route_id || routes.value[0]?.id
    if (!target) return
    simResult.value = (
      await api.post<S['SimulationResponse']>(`/api/v1/routes/${target}/simulate`, {
        host: sim.host,
        path: sim.path,
        method: sim.method,
        source_ip: sim.source_ip,
        forwarded_for: sim.forwarded_for || null,
        scheme: sim.scheme,
      })
    ).data
  } catch (e) {
    error.value = errorText(e)
  }
}

async function createRevision() {
  error.value = null
  try {
    revision.value = (await api.post<S['Revision']>('/api/v1/revisions', { expected_active_revision: gateway.value?.active_revision ?? 0 })).data
  } catch (e) {
    error.value = errorText(e)
  }
}

async function proposePublish() {
  if (!revision.value) return
  try {
    const ch = await api.post<S['Change']>('/api/v1/changes', { kind: 'publish', revision_id: revision.value.id })
    await router.push(`/changes/${ch.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Routes</h1>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice">{{ notice }}</div>
  <table data-testid="routes-table">
    <thead><tr><th>Host</th><th>Prefix</th><th>Pool</th><th>Options</th><th>State</th><th></th></tr></thead>
    <tbody>
      <tr v-for="r in routes" :key="r.id">
        <td class="mono">{{ r.host }}</td>
        <td class="mono">{{ r.prefix }}</td>
        <td>{{ poolName(r.pool_id) }}</td>
        <td class="small">{{ [r.strip_prefix && 'strip', r.websocket && 'websocket', r.force_https && 'https-only', r.certificate_id && 'tls'].filter(Boolean).join(', ') || '—' }}</td>
        <td>{{ r.enabled ? 'enabled' : 'disabled' }}</td>
        <td>
          <template v-if="editable">
            <button class="secondary" @click="edit(r)">Edit</button>
            <button class="secondary" @click="duplicate(r)">Duplicate</button>
            <button class="secondary" @click="archive(r)">Archive</button>
          </template>
        </td>
      </tr>
      <tr v-if="!routes.length"><td colspan="6" class="muted">No routes.</td></tr>
    </tbody>
  </table>

  <div v-if="editable" class="panel">
    <h2>{{ editing.id ? 'Edit route draft' : 'New route draft' }}</h2>
    <form class="row" data-testid="route-form" @submit.prevent="save">
      <label>Host <input v-model="form.host" name="host" placeholder="app.example.com" required /></label>
      <label>Path prefix <input v-model="form.prefix" name="prefix" required /></label>
      <label>Pool
        <select v-model="form.pool_id" name="pool_id" required>
          <option v-for="p in pools" :key="p.id" :value="p.id">{{ p.name }}</option>
        </select>
      </label>
      <label>Policy
        <select v-model="form.policy_id" name="policy_id"><option value="">none</option><option v-for="p in policies" :key="p.id" :value="p.id">{{ p.name }}</option></select>
      </label>
      <label>Certificate
        <select v-model="form.certificate_id" name="certificate_id"><option value="">none</option><option v-for="c in certs" :key="c.id" :value="c.id">{{ c.name }}</option></select>
      </label>
      <label class="inline"><input v-model="form.strip_prefix" type="checkbox" /> Strip prefix</label>
      <label class="inline"><input v-model="form.websocket" type="checkbox" /> WebSocket</label>
      <label class="inline"><input v-model="form.force_https" type="checkbox" /> Force HTTPS</label>
      <label class="inline"><input v-model="form.enabled" type="checkbox" /> Enabled</label>
      <button type="submit" data-testid="save-route">{{ editing.id ? 'Save draft' : 'Create draft' }}</button>
      <button v-if="editing.id" type="button" class="secondary" @click="reset">Cancel</button>
    </form>
  </div>

  <div v-if="can('simulate_route') && routes.length" class="panel">
    <h2>Simulate a request</h2>
    <p class="muted small">Predicted from the current draft. No traffic is sent and no rate-limit quota is used.</p>
    <form class="row" @submit.prevent="simulate">
      <label>Host <input v-model="sim.host" name="sim_host" required /></label>
      <label>Path <input v-model="sim.path" name="sim_path" required /></label>
      <label>Method <input v-model="sim.method" size="6" /></label>
      <label>Source IP <input v-model="sim.source_ip" /></label>
      <label>X-Forwarded-For <input v-model="sim.forwarded_for" /></label>
      <label>Scheme <select v-model="sim.scheme"><option>http</option><option>https</option></select></label>
      <button type="submit" data-testid="simulate">Simulate</button>
    </form>
    <div v-if="simResult" class="stack" data-testid="sim-result">
      <div v-if="simResult.result">
        <strong>{{ simResult.result.outcome }}</strong> · status {{ simResult.result.status }} · <span class="badge unknown">{{ simResult.result.verification }}</span>
        <ul><li v-for="(x, i) in simResult.result.explanation" :key="i">{{ x }}</li></ul>
        <div class="small">Candidate targets: {{ simResult.result.candidate_targets.join(', ') || 'none' }}</div>
      </div>
      <div v-for="(iss, i) in simResult.issues" :key="i" class="error">{{ iss.code }}: {{ iss.message }}</div>
    </div>
  </div>

  <div v-if="can('save_route_draft')" class="panel">
    <h2>Review and publish</h2>
    <p class="muted small">Active revision: {{ gateway?.active_revision ?? '—' }}. A revision freezes the current drafts into an immutable snapshot.</p>
    <button data-testid="create-revision" @click="createRevision">Create revision from drafts</button>
    <div v-if="revision" class="stack" data-testid="revision">
      <h3>Revision {{ revision.number }} <StatusBadge :state="revision.status === 'valid' ? 'healthy' : 'failed'" :label="revision.status" /></h3>
      <div class="mono small">digest {{ revision.digest }}</div>
      <div v-for="(iss, i) in revision.issues" :key="i" class="error">
        {{ iss.code }}: {{ iss.message }}
        <div v-if="iss.code === 'destination_not_allowed'" class="small" data-testid="network-hint">
          The gateway only connects to approved networks. <router-link to="/upstreams">Upstreams</router-link> lists the refused targets<template
            v-if="can('manage_allowlists')"
          >
            and links to <router-link :to="{ path: '/settings', query: { tab: 'gateway' } }">Settings → Gateway networks</router-link>
          </template><template v-else>; ask an administrator to approve them</template>. Then create the revision again.
        </div>
      </div>
      <DiffList :diff="revision.redacted_diff" />
      <button v-if="revision.status === 'valid' && can('propose_publish')" data-testid="propose-publish" @click="proposePublish">Propose publish</button>
    </div>
  </div>
</template>
