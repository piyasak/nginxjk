<script setup lang="ts">
import { computed, ref } from 'vue'
import { api, errorText, type S } from '../api/client'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'

type Mapping = S['Mapping']
type Setting = S['Setting']
type Tab = 'map' | 'tls' | 'other' | 'create'

const MAX_BYTES = 1024 * 1024
const config = ref('')
const plan = ref<S['ImportPlan'] | null>(null)
const analyzed = ref('')
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const busy = ref(false)
const tab = ref<Tab>('map')
const filter = ref<'all' | 'ready' | 'attention' | 'blocked'>('all')
const selected = ref<Set<string>>(new Set())
const open = ref<Set<string>>(new Set())
const applied = ref<S['ApplyResult'] | null>(null)

const effectLabel: Record<S['Effect'], string> = {
  migrated: 'Migrated',
  approximated: 'Behaves differently',
  automatic: 'Handled by RustGate',
  not_migrated: 'Not migrated',
}
const statusLabel: Record<S['Status'], string> = { ready: 'Ready', attention: 'Review', blocked: "Can't import" }

async function onFile(ev: Event) {
  const f = (ev.target as HTMLInputElement).files?.[0]
  if (!f) return
  error.value = null
  if (f.size > MAX_BYTES) {
    error.value = `${f.name} is larger than 1 MiB. Import one site file at a time.`
    return
  }
  config.value = await f.text()
}

async function analyze() {
  busy.value = true
  error.value = null
  notice.value = null
  applied.value = null
  try {
    const res = await api.post<S['ImportPlan']>('/api/v1/imports/nginx/analyze', { config: config.value })
    plan.value = res.data
    analyzed.value = config.value
    selected.value = new Set(mappings.value.filter((m) => m.status !== 'blocked').map((m) => m.key))
    open.value = new Set()
    tab.value = 'map'
    filter.value = 'all'
  } catch (e) {
    plan.value = null
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

const mappings = computed<Mapping[]>(() => (plan.value?.servers ?? []).flatMap((s) => s.mappings))
const stale = computed(() => plan.value !== null && analyzed.value !== config.value)
const visible = (m: Mapping) => filter.value === 'all' || m.status === filter.value
const servers = computed(() => (plan.value?.servers ?? []).map((s) => ({ ...s, rows: s.mappings.filter(visible) })))
const chosen = computed(() => mappings.value.filter((m) => selected.value.has(m.key) && m.status !== 'blocked'))
const tlsRows = computed(() => mappings.value.filter((m) => m.tls))

function toggle(set: Set<string>, key: string) {
  const next = new Set(set)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  return next
}

function where(m: Mapping): string {
  return `${m.route.host ?? m.inbound.server_name ?? '—'} ${m.inbound.location}`
}

interface OtherRow {
  where: string
  s: Setting
}
const otherRows = computed<OtherRow[]>(() => {
  if (!plan.value) return []
  const rows: OtherRow[] = []
  const seen = new Set<string>()
  const add = (w: string, s: Setting) => {
    const k = `${s.line}|${s.directive}|${s.value}|${w}`
    if (seen.has(k)) return
    seen.add(k)
    rows.push({ where: w, s })
  }
  plan.value.global.forEach((s) => add('Global / http', s))
  plan.value.servers.forEach((sv) => sv.settings.forEach((s) => add(`server line ${sv.line}`, s)))
  plan.value.pools.forEach((p) => p.settings.forEach((s) => add(p.source, s)))
  // a location's inherited settings repeat for every server_name: show them once per location
  plan.value.servers.forEach((sv) => {
    const byLine = new Map<number, Mapping>()
    sv.mappings.forEach((m) => byLine.has(m.line) || byLine.set(m.line, m))
    byLine.forEach((m) => m.settings.forEach((s) => add(`location ${m.inbound.location} (line ${m.line})`, s)))
  })
  const order: S['Effect'][] = ['not_migrated', 'approximated', 'migrated', 'automatic']
  return rows.sort((a, b) => order.indexOf(a.s.effect) - order.indexOf(b.s.effect) || a.s.line - b.s.line)
})
const effectCounts = computed(() => {
  const c: Record<string, number> = {}
  otherRows.value.forEach((r) => (c[r.s.effect] = (c[r.s.effect] ?? 0) + 1))
  return c
})
const effectFilter = ref<S['Effect'] | 'all'>('all')

const poolsToCreate = computed(() => {
  const names = new Set(chosen.value.map((m) => m.route.pool).filter(Boolean))
  return (plan.value?.pools ?? []).filter((p) => names.has(p.name))
})
const policiesToCreate = computed(() => {
  const names = new Set(chosen.value.map((m) => m.route.policy).filter(Boolean))
  return (plan.value?.policies ?? []).filter((p) => names.has(p.name))
})
const poolOf = (name?: string | null) => plan.value?.pools.find((p) => p.name === name)
const policyOf = (name?: string | null) => plan.value?.policies.find((p) => p.name === name)

async function apply() {
  if (!plan.value) return
  busy.value = true
  error.value = null
  try {
    const res = await api.post<S['ApplyResult']>('/api/v1/imports/nginx/apply', {
      config: analyzed.value,
      digest: plan.value.digest,
      mappings: chosen.value.map((m) => m.key),
    })
    const msg = `Created ${res.data.routes.length} route draft(s), ${res.data.pools.length} pool(s) and ${res.data.policies.length} policy(ies). Nothing is live yet: review them under Routes, then create a revision and publish.`
    // re-analyze so the map shows the new routes as existing
    await analyze()
    applied.value = res.data
    notice.value = msg
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

// IPv4 and IPv6 listen lines on the same port read as one listener
const listenBadges = (ls: S['Listen'][]) => [...new Set(ls.map((l) => `${l.ssl ? 'HTTPS' : 'HTTP'} :${l.port}`))]
const kb = (n?: number | null) => (n == null ? 'default' : n >= 1048576 ? `${(n / 1048576).toFixed(n % 1048576 ? 1 : 0)} MiB` : `${Math.round(n / 1024)} KiB`)
const secs = (ms: number) => (ms >= 60000 ? `${ms / 60000} min` : `${ms / 1000} s`)
</script>

<template>
  <h1>Import from nginx</h1>
  <p class="muted">
    Upload an nginx configuration to see how each site and location maps to RustGate. Nothing is created until you choose
    <b>Create drafts</b>, and drafts only go live through the normal revision, approval and publish steps. The file is analysed
    on the controller and isn't stored; <code>include</code> lines are not followed.
  </p>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice" data-testid="notice">
    {{ notice }} <router-link v-if="applied" to="/routes">Go to Routes</router-link>
  </div>

  <div class="panel stack">
    <div class="row">
      <label>nginx file (.conf, up to 1 MiB) <input type="file" accept=".conf,.txt,text/plain" data-testid="import-file" @change="onFile" /></label>
    </div>
    <label>Or paste the configuration
      <textarea v-model="config" name="config" rows="8" spellcheck="false" placeholder="server { listen 80; server_name app.example.com; location / { proxy_pass http://10.0.0.5:8080; } }" data-testid="import-text"></textarea>
    </label>
    <div class="row">
      <button :disabled="busy || !config.trim()" data-testid="analyze" @click="analyze">Analyze</button>
      <span v-if="stale" class="badge warn">The text changed since the last analysis: analyze again</span>
    </div>
  </div>

  <template v-if="plan">
    <div class="grid" data-testid="import-summary">
      <div class="stat"><div class="muted small">Routes found</div><div class="value">{{ plan.summary.mappings }}</div><div class="small muted">from {{ plan.summary.servers }} server blocks</div></div>
      <div class="stat"><div class="muted small">Ready</div><div class="value" style="color: var(--ok)">{{ plan.summary.ready }}</div></div>
      <div class="stat"><div class="muted small">Need review</div><div class="value" style="color: var(--warn)">{{ plan.summary.attention }}</div></div>
      <div class="stat"><div class="muted small">Can't import</div><div class="value" style="color: var(--bad)">{{ plan.summary.blocked }}</div></div>
      <div class="stat"><div class="muted small">HTTPS routes</div><div class="value">{{ plan.summary.https_mappings }}</div></div>
      <div class="stat"><div class="muted small">Settings not migrated</div><div class="value">{{ plan.summary.not_migrated }}</div></div>
    </div>

    <div class="tabs" style="margin-top: 16px">
      <button :class="{ active: tab === 'map' }" data-testid="tab-map" @click="tab = 'map'">Map: in → out</button>
      <button :class="{ active: tab === 'tls' }" data-testid="tab-tls" @click="tab = 'tls'">SSL / TLS ({{ tlsRows.length }})</button>
      <button :class="{ active: tab === 'other' }" data-testid="tab-other" @click="tab = 'other'">Other settings ({{ otherRows.length }})</button>
      <button :class="{ active: tab === 'create' }" data-testid="tab-create" @click="tab = 'create'">Create drafts ({{ chosen.length }})</button>
    </div>

    <!-- MAP -->
    <template v-if="tab === 'map'">
      <div class="row" style="margin-bottom: 12px">
        <label v-for="f in (['all', 'ready', 'attention', 'blocked'] as const)" :key="f" class="inline">
          <input v-model="filter" type="radio" name="filter" :value="f" /> {{ f === 'all' ? 'All' : statusLabel[f] }}
        </label>
      </div>
      <div v-for="sv in servers" :key="sv.line" class="panel" data-testid="server-group">
        <div class="server-head">
          <b>server</b> <span class="muted small">line {{ sv.line }}</span>
          <span class="mono">{{ sv.names.join(' ') || '(no server_name)' }}</span>
          <span v-for="l in listenBadges(sv.listen)" :key="l" class="badge" :class="l.startsWith('HTTPS') ? 'ok' : 'unknown'">{{ l }}</span>
          <span v-if="sv.role === 'redirect'" class="badge warn">HTTP → HTTPS redirect</span>
        </div>
        <p v-if="sv.role === 'redirect'" class="small muted">This server only redirects to HTTPS. It becomes <b>Force HTTPS</b> on the matching HTTPS routes; no separate route is created.</p>
        <p v-else-if="!sv.mappings.length" class="small muted">No locations to import.</p>
        <div v-for="m in sv.rows" :key="m.key" class="map-row" :class="m.status" data-testid="map-row">
          <input type="checkbox" :aria-label="`Import ${where(m)}`" :disabled="m.status === 'blocked'" :checked="selected.has(m.key) && m.status !== 'blocked'" @change="selected = toggle(selected, m.key)" />
          <div class="node in">
            <div class="node-title">IN <span class="badge" :class="m.inbound.scheme.includes('https') ? 'ok' : 'unknown'">{{ m.inbound.scheme.toUpperCase() }}</span></div>
            <div class="mono">{{ m.inbound.server_name || '—' }}</div>
            <div class="mono">location {{ m.inbound.location }}</div>
            <div class="small muted">ports {{ m.inbound.ports.join(', ') }} · {{ m.inbound.match_kind }} match</div>
          </div>
          <div class="arrow">→</div>
          <div class="node gw">
            <div class="node-title">RUSTGATE ROUTE</div>
            <div class="mono">{{ m.route.host ?? '— no host —' }}{{ m.route.prefix ?? '' }}</div>
            <div class="chips">
              <span v-if="m.route.strip_prefix" class="chip">strip prefix</span>
              <span v-if="m.route.websocket" class="chip">WebSocket</span>
              <span v-if="m.route.force_https" class="chip">Force HTTPS</span>
              <span v-if="m.tls" class="chip" :class="m.tls.certificate_name ? '' : 'chip-warn'">TLS: {{ m.tls.certificate_name ?? 'certificate needed' }}</span>
              <span v-if="m.route.policy" class="chip" :title="JSON.stringify(policyOf(m.route.policy))">policy {{ m.route.policy }}</span>
            </div>
          </div>
          <div class="arrow">→</div>
          <div class="node out">
            <div class="node-title">OUT <span v-if="m.outbound" class="badge" :class="m.outbound.scheme === 'https' ? 'ok' : 'unknown'">{{ m.outbound.scheme.toUpperCase() }}</span></div>
            <template v-if="m.outbound">
              <div class="mono">pool {{ m.route.pool ?? '—' }}<span v-if="m.outbound.upstream" class="muted"> (upstream {{ m.outbound.upstream }})</span></div>
              <div v-for="t in m.outbound.targets" :key="t" class="mono">{{ t }}{{ m.outbound.path && !m.route.strip_prefix ? m.outbound.path : '' }}</div>
              <div v-if="poolOf(m.route.pool)" class="small muted">connect {{ secs(poolOf(m.route.pool)!.connect_ms) }} · body {{ kb(poolOf(m.route.pool)!.max_body_bytes) }}</div>
            </template>
            <div v-else class="small muted">no upstream</div>
          </div>
          <div class="status">
            <StatusBadge :state="m.status" :label="statusLabel[m.status]" />
            <button class="link details" @click="open = toggle(open, m.key)">{{ open.has(m.key) ? 'Hide' : 'Details' }}</button>
          </div>
          <div v-if="m.blockers.length || m.warnings.length || open.has(m.key)" class="reasons">
            <div v-for="b in m.blockers" :key="b" class="reason bad">✕ {{ b }}</div>
            <div v-for="w in m.warnings" :key="w" class="reason warn">! {{ w }}</div>
            <table v-if="open.has(m.key)" class="settings">
              <thead><tr><th>Line</th><th>Directive</th><th>Value</th><th>In RustGate</th><th>Why</th></tr></thead>
              <tbody>
                <tr v-for="s in m.settings" :key="`${s.line}${s.directive}${s.value}`">
                  <td>{{ s.line }}</td><td class="mono">{{ s.directive }}</td><td class="mono">{{ s.value }}</td>
                  <td><StatusBadge :state="s.effect" :label="effectLabel[s.effect]" /></td><td class="small">{{ s.message }}</td>
                </tr>
                <tr v-if="!m.settings.length"><td colspan="5" class="muted">No other settings on this location.</td></tr>
              </tbody>
            </table>
          </div>
        </div>
        <p v-if="sv.mappings.length && !sv.rows.length" class="small muted">No rows match the filter.</p>
      </div>
    </template>

    <!-- SSL -->
    <template v-if="tab === 'tls'">
      <p class="muted small">RustGate never reads certificate files from the nginx host. Upload each certificate under <router-link to="/certificates">Certificates</router-link>; an analysis matches it to routes by host name. Protocol and cipher settings are replaced by RustGate's own TLS settings.</p>
      <table v-if="tlsRows.length" data-testid="tls-table">
        <thead><tr><th>Host</th><th>nginx certificate</th><th>nginx key</th><th>Protocols</th><th>RustGate certificate</th><th>Force HTTPS</th></tr></thead>
        <tbody>
          <tr v-for="m in tlsRows" :key="m.key">
            <td class="mono">{{ m.route.host ?? m.inbound.server_name }}{{ m.route.prefix ?? '' }}</td>
            <td class="mono">{{ m.tls!.certificate_path ?? '— missing —' }}</td>
            <td class="mono">{{ m.tls!.key_path ?? '— missing —' }}</td>
            <td>{{ m.tls!.protocols.join(' ') || 'default' }}</td>
            <td><StatusBadge v-if="m.tls!.certificate_name" state="ready" :label="m.tls!.certificate_name" /><StatusBadge v-else state="attention" label="Upload needed" /></td>
            <td>{{ m.route.force_https ? (m.tls!.certificate_name ? 'yes' : 'after upload') : 'no' }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted">No HTTPS server blocks in this file.</p>
    </template>

    <!-- OTHER -->
    <template v-if="tab === 'other'">
      <div class="row" style="margin-bottom: 12px">
        <label class="inline"><input v-model="effectFilter" type="radio" name="effect" value="all" /> All</label>
        <label v-for="(label, k) in effectLabel" :key="k" class="inline"><input v-model="effectFilter" type="radio" name="effect" :value="k" /> {{ label }} ({{ effectCounts[k] ?? 0 }})</label>
      </div>
      <table data-testid="other-table">
        <thead><tr><th>Line</th><th>Where</th><th>Directive</th><th>Value</th><th>In RustGate</th><th>Why</th></tr></thead>
        <tbody>
          <tr v-for="r in otherRows.filter((x) => effectFilter === 'all' || x.s.effect === effectFilter)" :key="`${r.where}${r.s.line}${r.s.directive}${r.s.value}`">
            <td>{{ r.s.line }}</td><td class="small">{{ r.where }}</td><td class="mono">{{ r.s.directive }}</td><td class="mono">{{ r.s.value }}</td>
            <td><StatusBadge :state="r.s.effect" :label="effectLabel[r.s.effect]" /></td><td class="small">{{ r.s.message }}</td>
          </tr>
        </tbody>
      </table>
    </template>

    <!-- CREATE -->
    <template v-if="tab === 'create'">
      <p class="muted small">These drafts are created in one step. Names already used on this gateway get a suffix. Rows that can't be imported are never created.</p>
      <h2>Routes ({{ chosen.length }})</h2>
      <table>
        <thead><tr><th>Host and prefix</th><th>Pool</th><th>Policy</th><th>Options</th><th>Status</th></tr></thead>
        <tbody>
          <tr v-for="m in chosen" :key="m.key">
            <td class="mono">{{ m.route.host }}{{ m.route.prefix }}</td><td>{{ m.route.pool }}</td><td>{{ m.route.policy ?? '—' }}</td>
            <td class="small">{{ [m.route.strip_prefix && 'strip prefix', m.route.websocket && 'WebSocket', m.route.force_https && (m.tls?.certificate_name ? 'Force HTTPS' : 'Force HTTPS after certificate upload'), m.tls?.certificate_name && `certificate ${m.tls.certificate_name}`].filter(Boolean).join(', ') || '—' }}</td>
            <td><StatusBadge :state="m.status" :label="statusLabel[m.status]" /></td>
          </tr>
          <tr v-if="!chosen.length"><td colspan="5" class="muted">Nothing selected. Tick rows on the Map tab.</td></tr>
        </tbody>
      </table>
      <h2>Pools ({{ poolsToCreate.length }})</h2>
      <table>
        <thead><tr><th>Name</th><th>From</th><th>Targets</th><th>Upstream TLS</th><th>Timeouts</th><th>Max body</th></tr></thead>
        <tbody>
          <tr v-for="p in poolsToCreate" :key="p.name">
            <td class="mono">{{ p.name }}</td><td class="small">{{ p.source }} (line {{ p.line }})</td><td class="mono">{{ p.targets.join(', ') }}</td>
            <td>{{ p.tls ? `yes${p.tls_server_name ? ` (SNI ${p.tls_server_name})` : ''}` : 'no' }}</td>
            <td class="small">connect {{ secs(p.connect_ms) }}, header {{ secs(p.response_header_ms) }}, idle {{ secs(p.upgrade_idle_ms) }}</td><td>{{ kb(p.max_body_bytes) }}</td>
          </tr>
        </tbody>
      </table>
      <h2>Policies ({{ policiesToCreate.length }})</h2>
      <table>
        <thead><tr><th>Name</th><th>Allow</th><th>Deny</th><th>Rate limit</th></tr></thead>
        <tbody>
          <tr v-for="p in policiesToCreate" :key="p.name">
            <td class="mono">{{ p.name }}</td><td class="mono">{{ p.allow_cidrs.join(', ') || 'everyone' }}</td><td class="mono">{{ p.deny_cidrs.join(', ') || '—' }}</td>
            <td>{{ p.rate_per_sec ? `${p.rate_per_sec}/s, burst ${p.burst}` : '—' }}</td>
          </tr>
          <tr v-if="!policiesToCreate.length"><td colspan="4" class="muted">None.</td></tr>
        </tbody>
      </table>
    </template>

    <div class="row" style="margin-top: 16px">
      <button :disabled="busy || stale || !chosen.length" data-testid="apply-import" @click="apply">Create {{ chosen.length }} draft route(s)</button>
      <span class="muted small">{{ chosen.length }} selected · {{ poolsToCreate.length }} pool(s) · {{ policiesToCreate.length }} policy(ies)</span>
    </div>
  </template>
</template>

<style scoped>
.server-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 8px; }
.map-row { display: grid; grid-template-columns: 24px minmax(0, 1fr) 24px minmax(0, 1fr) 24px minmax(0, 1fr) 110px; gap: 8px; align-items: stretch; padding: 10px 0; border-top: 1px solid var(--border); }
.map-row > input { align-self: center; }
.node { border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; background: #fff; min-width: 0; }
.node.in { border-left: 4px solid #6b7a99; }
.node.gw { border-left: 4px solid var(--accent); }
.node.out { border-left: 4px solid var(--ok); }
.map-row.blocked .node { opacity: 0.65; }
.node-title { font-size: 11px; font-weight: 700; color: var(--muted); margin-bottom: 4px; display: flex; gap: 6px; align-items: center; }
.arrow { align-self: center; text-align: center; color: var(--muted); font-size: 18px; }
.status { align-self: center; display: flex; flex-direction: column; gap: 6px; align-items: flex-start; }
.details { color: var(--accent); }
.chips { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 4px; }
.chip { font-size: 11px; padding: 1px 6px; border-radius: 8px; background: #eef4ff; border: 1px solid #c8d8fb; }
.chip-warn { background: #fff4d6; border-color: #e7c96a; }
.reasons { grid-column: 2 / -1; }
.reason { font-size: 13px; margin: 2px 0; }
.reason.bad { color: var(--bad); }
.reason.warn { color: var(--warn); }
.settings { margin-top: 6px; }
@media (max-width: 1000px) {
  .map-row { grid-template-columns: 24px minmax(0, 1fr); }
  .arrow { display: none; }
  .map-row > .node, .map-row > .status { grid-column: 2; }
}
</style>
