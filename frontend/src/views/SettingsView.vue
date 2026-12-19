<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, errorText, qs, type S } from '../api/client'
import { can } from '../session'
import { dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'

const router = useRouter()
const route = useRoute()
const ROLES = ['viewer', 'developer', 'operator', 'analyst', 'administrator']
type Tab = 'users' | 'gateway' | 'https' | 'webhooks' | 'audit'
const tabs: { id: Tab; label: string; perm: string }[] = [
  { id: 'users', label: 'Users & roles', perm: 'manage_accounts' },
  { id: 'gateway', label: 'Gateway networks', perm: 'manage_allowlists' },
  { id: 'https', label: 'Automatic HTTPS', perm: 'manage_system' },
  { id: 'webhooks', label: 'Notifications', perm: 'manage_system' },
  { id: 'audit', label: 'Audit log', perm: 'view_audit' },
]
const visibleTabs = tabs.filter((t) => can(t.perm))
const asked = visibleTabs.find((t) => t.id === route.query.tab)
const tab = ref<Tab>(asked?.id ?? visibleTabs[0]?.id ?? 'users')
const error = ref<string | null>(null)
const notice = ref<string | null>(null)

const users = ref<S['UserView'][]>([])
const newUser = reactive({ username: '', display_name: '', password: '', role: 'viewer' })
const grant = reactive<Record<string, { role: string; scope_type: string; scope_id: string }>>({})

const gateway = ref<S['Gateway'] | null>(null)
const gwEtag = ref('')
const nets = reactive({ approved_networks: '', trusted_proxies: '', management_networks: '' })

const acme = ref<S['AcmeStatus'] | null>(null)
const terms = reactive({ contact_email: '', agree_terms: false })
// Terms pages of well-known CAs; other directories show their URL only.
const termsUrl = (url?: string | null) => (url?.includes('api.letsencrypt.org') ? 'https://letsencrypt.org/repository/' : null)

const webhooks = ref<S['Webhook'][]>([])
const deliveries = ref<S['Delivery'][]>([])
const newHook = reactive({ name: '', url: '', min_severity: 'high' })
const secret = ref<string | null>(null)

const audit = ref<S['AuditEntry'][]>([])
const auditCursor = ref<string | null>(null)
const auditFilter = reactive({ result: '', resource_id: '' })

const lines = (s: string) => s.split(/[\s,]+/).filter(Boolean)
// Upstreams links here with ?approve=<cidr>,… for targets the gateway refuses. The query is
// untrusted: keep only plain CIDRs, add them to the form, and save nothing until the user does.
const CIDR = /^(?:\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}|[0-9a-fA-F:]+\/\d{1,3})$/
let prefill = typeof route.query.approve === 'string' ? route.query.approve.split(',').filter((c) => CIDR.test(c)).slice(0, 16) : []

async function load() {
  error.value = null
  try {
    if (tab.value === 'users') {
      users.value = (await api.get<S['UserView'][]>('/api/v1/users')).data
      for (const u of users.value) grant[u.id] ??= { role: 'viewer', scope_type: 'global', scope_id: '' }
    } else if (tab.value === 'gateway') {
      const list = (await api.get<S['Gateway'][]>('/api/v1/gateways')).data
      if (list[0]) {
        const r = await api.get<S['Gateway']>(`/api/v1/gateways/${list[0].id}`)
        gateway.value = r.data
        gwEtag.value = r.etag ?? ''
        nets.approved_networks = r.data.approved_networks.join('\n')
        nets.trusted_proxies = r.data.trusted_proxies.join('\n')
        nets.management_networks = r.data.management_networks.join('\n')
        const missing = prefill.filter((c) => !r.data.approved_networks.includes(c))
        prefill = []
        if (missing.length) {
          nets.approved_networks = [...r.data.approved_networks, ...missing].join('\n')
          notice.value = `Added ${missing.join(', ')} to approved upstream networks. Review, then Save to apply.`
        }
      }
    } else if (tab.value === 'https') {
      acme.value = (await api.get<S['AcmeStatus']>('/api/v1/acme')).data
      terms.contact_email = acme.value.account?.contact_email ?? ''
    } else if (tab.value === 'webhooks') {
      const [w, d] = await Promise.all([api.get<S['Webhook'][]>('/api/v1/webhooks'), api.get<S['Delivery'][]>('/api/v1/deliveries')])
      webhooks.value = w.data
      deliveries.value = d.data
    } else {
      await loadAudit()
    }
  } catch (e) {
    error.value = errorText(e)
  }
}
async function loadAudit(more = false) {
  const p = (await api.get<S['Page_AuditEntry']>(`/api/v1/audit${qs({ ...auditFilter, cursor: more ? auditCursor.value : null, limit: 100 })}`)).data
  audit.value = more ? [...audit.value, ...p.items] : p.items
  auditCursor.value = p.next_cursor ?? null
}
onMounted(load)

async function run(fn: () => Promise<unknown>, ok?: string) {
  error.value = null
  notice.value = null
  try {
    await fn()
    if (ok) notice.value = ok
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}

const createUser = () =>
  run(async () => {
    await api.post('/api/v1/users', { username: newUser.username, display_name: newUser.display_name, password: newUser.password, grants: [{ role: newUser.role, scope_type: 'global' }] })
    Object.assign(newUser, { username: '', display_name: '', password: '', role: 'viewer' })
  }, 'User created.')
const addGrant = (u: S['UserView']) => {
  const g = grant[u.id]
  if (!g) return Promise.resolve()
  return run(() => api.post(`/api/v1/users/${u.id}/grants`, { role: g.role, scope_type: g.scope_type, scope_id: g.scope_type === 'global' ? null : g.scope_id }), 'Grant added.')
}
const revokeGrant = (u: S['UserView'], gid: string) => run(() => api.del(`/api/v1/users/${u.id}/grants/${gid}`), 'Grant revoked.')
const disableUser = (u: S['UserView']) => confirm(`Disable ${u.username}? Active sessions end immediately.`) && run(() => api.post(`/api/v1/users/${u.id}/disable`), 'User disabled.')

const saveNetworks = () =>
  gateway.value &&
  run(
    () =>
      api.patch(
        `/api/v1/gateways/${gateway.value!.id}`,
        { approved_networks: lines(nets.approved_networks), trusted_proxies: lines(nets.trusted_proxies), management_networks: lines(nets.management_networks) },
        gwEtag.value,
      ),
    'Network settings saved. They apply to the next published revision.',
  )

async function proposeActivate() {
  if (!gateway.value) return
  error.value = null
  try {
    const ch = await api.post<S['Change']>('/api/v1/changes', { kind: 'activate', gateway_id: gateway.value.id })
    await router.push(`/changes/${ch.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}

const acceptTerms = () =>
  run(() => api.put('/api/v1/acme', { contact_email: terms.contact_email || null, agree_terms: terms.agree_terms }), 'Account created with the certificate authority. Automatic HTTPS is ready.')

const createHook = () =>
  run(async () => {
    const r = await api.post<S['Webhook'] & { signing_secret: string }>('/api/v1/webhooks', { ...newHook })
    secret.value = r.data.signing_secret
    Object.assign(newHook, { name: '', url: '' })
  })
const toggleHook = (w: S['Webhook']) => run(() => api.patch(`/api/v1/webhooks/${w.id}`, { enabled: !w.enabled }))
const retry = (d: S['Delivery']) => run(() => api.post(`/api/v1/deliveries/${d.id}/retry`), 'Delivery requeued.')
</script>

<template>
  <h1>Settings</h1>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice" data-testid="notice">{{ notice }}</div>
  <div class="tabs">
    <button v-for="t in visibleTabs" :key="t.id" :class="{ active: tab === t.id }" :data-testid="`tab-${t.id}`" @click="tab = t.id; load()">{{ t.label }}</button>
  </div>
  <p v-if="!visibleTabs.length" class="muted">You have no administrative permissions.</p>

  <template v-if="tab === 'users' && can('manage_accounts')">
    <table data-testid="users-table">
      <thead><tr><th>User</th><th>Grants</th><th>Add grant</th><th></th></tr></thead>
      <tbody>
        <tr v-for="u in users" :key="u.id">
          <td>{{ u.display_name }} <span class="mono">{{ u.username }}</span> <span v-if="u.disabled" class="badge bad">disabled</span></td>
          <td>
            <div v-for="g in u.grants" :key="g.id" class="small">
              {{ g.role }} @ {{ g.scope_type }}{{ g.scope_id ? `:${g.scope_id.slice(0, 8)}` : '' }}
              <button class="link" style="color: var(--bad)" @click="revokeGrant(u, g.id)">revoke</button>
            </div>
          </td>
          <td>
            <div v-if="grant[u.id] && !u.disabled" class="row">
              <select v-model="grant[u.id]!.role"><option v-for="r in ROLES" :key="r">{{ r }}</option></select>
              <select v-model="grant[u.id]!.scope_type"><option>global</option><option>cluster</option><option>gateway</option><option>service</option></select>
              <input v-if="grant[u.id]!.scope_type !== 'global'" v-model="grant[u.id]!.scope_id" placeholder="scope id" />
              <button class="secondary" @click="addGrant(u)">Add</button>
            </div>
          </td>
          <td><button v-if="!u.disabled" class="danger" @click="disableUser(u)">Disable</button></td>
        </tr>
      </tbody>
    </table>
    <div class="panel" style="margin-top: 16px">
      <h2>New user</h2>
      <form class="row" data-testid="user-form" @submit.prevent="createUser">
        <label>Username <input v-model="newUser.username" name="new_username" required /></label>
        <label>Display name <input v-model="newUser.display_name" name="new_display_name" required /></label>
        <label>Initial password (12+ characters) <input v-model="newUser.password" name="new_password" type="password" minlength="12" required autocomplete="new-password" /></label>
        <label>Role <select v-model="newUser.role" name="new_role"><option v-for="r in ROLES" :key="r">{{ r }}</option></select></label>
        <button type="submit">Create user</button>
      </form>
    </div>
  </template>

  <div v-if="tab === 'gateway' && gateway" class="panel">
    <h2>{{ gateway.name }} <StatusBadge :state="gateway.sync_state" /> <span class="badge" :class="gateway.environment === 'production' ? 'warn' : 'unknown'" data-testid="gateway-env">{{ gateway.environment }}</span></h2>
    <div v-if="gateway.environment === 'development' && can('manage_system')" class="notice">
      This gateway is in development: publishes do not need independent approval.
      <button class="secondary" data-testid="propose-activate" @click="proposeActivate">Propose production activation</button>
    </div>
    <p class="muted small">One CIDR per line. Upstream targets must resolve inside approved networks; X-Forwarded-For is only trusted from trusted proxies.</p>
    <form class="stack" data-testid="networks-form" @submit.prevent="saveNetworks">
      <div class="row">
        <label>Approved upstream networks <textarea v-model="nets.approved_networks" name="approved_networks" rows="6" cols="30" /></label>
        <label>Trusted proxies <textarea v-model="nets.trusted_proxies" rows="6" cols="30" /></label>
        <label>Management networks <textarea v-model="nets.management_networks" rows="6" cols="30" /></label>
      </div>
      <button type="submit" data-testid="save-networks">Save</button>
    </form>
  </div>

  <div v-if="tab === 'https' && acme" class="panel stack" data-testid="acme-settings">
    <h2>Automatic HTTPS</h2>
    <p v-if="!acme.enabled" class="muted">
      Off. To let RustGate get and renew certificates by itself, set <span class="mono">RUSTGATE_ACME_DIRECTORY</span> (for example
      <span class="mono">letsencrypt</span>) on the controller and restart it. Until then nothing contacts a certificate authority.
    </p>
    <template v-else>
      <p>
        Certificate authority: <b>{{ acme.directory_label }}</b> <span class="mono small">{{ acme.directory_url }}</span>
        <span v-if="acme.staging" class="badge warn">test certificates</span>
      </p>
      <p class="muted small">
        Domains must point at this gateway and port 80 must be reachable from the internet (HTTP-01). Certificates renew 30 days before
        expiry; a renewed certificate goes live with the next publish, like any rotation.
      </p>
      <p v-if="acme.ready" class="notice">Ready. Terms accepted {{ dt(acme.account?.agreed_at) }}{{ acme.account?.contact_email ? ` (notices to ${acme.account.contact_email})` : '' }}.</p>
      <p v-else-if="acme.account" class="warning">The account was created for another certificate authority. Accept the terms again for this one.</p>
      <form class="stack" @submit.prevent="acceptTerms">
        <label>Contact e-mail for expiry and policy notices (optional) <input v-model="terms.contact_email" type="email" name="contact_email" /></label>
        <label class="inline">
          <input v-model="terms.agree_terms" type="checkbox" name="agree_terms" data-testid="agree-terms" />
          I accept the certificate authority's terms of service<template v-if="termsUrl(acme.directory_url)">
            (<a :href="termsUrl(acme.directory_url)!" target="_blank" rel="noopener noreferrer">read them</a>)</template>.
        </label>
        <button type="submit" :disabled="!terms.agree_terms" data-testid="accept-terms">{{ acme.ready ? 'Update account' : 'Create account' }}</button>
      </form>
    </template>
  </div>

  <template v-if="tab === 'webhooks'">
    <div v-if="secret" class="notice" data-testid="webhook-secret">
      Signing secret (shown once; verify the <span class="mono">x-rustgate-signature</span> HMAC-SHA256 header with it): <span class="mono">{{ secret }}</span>
    </div>
    <table data-testid="webhooks-table">
      <thead><tr><th>Name</th><th>URL</th><th>Min severity</th><th>Enabled</th><th></th></tr></thead>
      <tbody>
        <tr v-for="w in webhooks" :key="w.id">
          <td>{{ w.name }}</td><td class="mono">{{ w.url }}</td><td>{{ w.min_severity }}</td><td>{{ w.enabled ? 'yes' : 'no' }}</td>
          <td><button class="secondary" @click="toggleHook(w)">{{ w.enabled ? 'Disable' : 'Enable' }}</button></td>
        </tr>
        <tr v-if="!webhooks.length"><td colspan="5" class="muted">No webhooks.</td></tr>
      </tbody>
    </table>
    <form class="row panel" style="margin-top: 12px" @submit.prevent="createHook">
      <label>Name <input v-model="newHook.name" required /></label>
      <label>HTTPS URL (allowlisted hosts only) <input v-model="newHook.url" type="url" size="40" required /></label>
      <label>Min severity <select v-model="newHook.min_severity"><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
      <button type="submit">Add webhook</button>
    </form>
    <h2>Deliveries</h2>
    <table data-testid="deliveries-table">
      <thead><tr><th>Webhook</th><th>Status</th><th>Attempts</th><th>Last result</th><th>Next attempt</th><th></th></tr></thead>
      <tbody>
        <tr v-for="d in deliveries" :key="d.id">
          <td>{{ d.webhook_name }}</td><td><StatusBadge :state="d.status" /></td><td>{{ d.attempts }}</td>
          <td class="small">{{ d.last_status ?? '' }} {{ d.last_error ?? '' }}</td><td>{{ d.status === 'pending' ? dt(d.next_attempt_at) : '—' }}</td>
          <td><button v-if="d.status === 'exhausted' || d.status === 'failed'" class="secondary" @click="retry(d)">Retry</button></td>
        </tr>
        <tr v-if="!deliveries.length"><td colspan="6" class="muted">No deliveries.</td></tr>
      </tbody>
    </table>
  </template>

  <template v-if="tab === 'audit'">
    <form class="row" style="margin-bottom: 8px" @submit.prevent="loadAudit()">
      <label>Result <select v-model="auditFilter.result"><option value="">all</option><option>allowed</option><option>denied</option><option>succeeded</option><option>failed</option></select></label>
      <label>Resource ID <input v-model="auditFilter.resource_id" /></label>
      <button type="submit" class="secondary">Filter</button>
    </form>
    <table data-testid="audit-table">
      <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Resource</th><th>Result</th><th>Request</th></tr></thead>
      <tbody>
        <tr v-for="a in audit" :key="a.id">
          <td>{{ dt(a.at) }}</td><td>{{ a.actor_name ?? 'system' }}</td><td>{{ a.action }}</td>
          <td class="small">{{ a.resource_type }} <span class="mono">{{ a.resource_id?.slice(0, 12) }}</span></td>
          <td><span class="badge" :class="a.result === 'denied' || a.result === 'failed' ? 'bad' : 'ok'">{{ a.result }}</span></td>
          <td class="mono">{{ a.request_id?.slice(0, 12) }}</td>
        </tr>
      </tbody>
    </table>
    <button v-if="auditCursor" class="secondary" @click="loadAudit(true)">Load more</button>
  </template>
</template>
