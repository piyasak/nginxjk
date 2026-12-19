<script setup lang="ts">
// Map editor for an existing website (WS-03). Drag "New path" onto the domain, "New
// server" onto a path, or a server onto another path; click any box to change it in the
// panel. Every action also has a button, so the map works without a mouse.
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError, errorText, type S } from '../api/client'
import ErrorBanner from '../components/ErrorBanner.vue'
import HttpsChooser from '../components/HttpsChooser.vue'
import LangSwitch from '../components/LangSwitch.vue'
import SiteMap from '../components/SiteMap.vue'
import { issueText, lang, t } from '../i18n'
import { useSiteCheck } from '../useSiteCheck'
import {
  blockedFromIssues,
  displayHost,
  draftFromSite,
  emptyDraft,
  goLive,
  healthByRoute,
  moveServer,
  newPath,
  newServer,
  serverForField,
  toInput,
  type GoLive,
  type HttpsMode,
  type Issue,
} from '../sites'

const props = defineProps<{ host: string }>()
const router = useRouter()

const site = ref<S['Site'] | null>(null)
const draft = ref(emptyDraft())
const baseline = ref('')
const selected = ref<string | null>('domain')
const health = ref<ReturnType<typeof healthByRoute>>({})
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const conflict = ref(false)
const busy = ref(false)
const outcome = ref<GoLive | null>(null)
const gatewayId = computed(() => site.value?.gateway_id)
const { result, checking } = useSiteCheck(draft, gatewayId)

async function load(host = props.host) {
  error.value = null
  conflict.value = false
  try {
    site.value = (await api.get<S['Site']>(`/api/v1/sites/${encodeURIComponent(host)}`)).data
    draft.value = draftFromSite(site.value)
    baseline.value = JSON.stringify(toInput(draft.value))
    selected.value = 'domain'
  } catch (e) {
    error.value = errorText(e)
  }
  try {
    health.value = healthByRoute((await api.get<S['Overview']>('/api/v1/overview')).data.routes)
  } catch {
    health.value = {}
  }
}
onMounted(() => load())

const issues = computed<Issue[]>(() => result.value?.issues ?? [])
const blocked = computed(() => blockedFromIssues(draft.value, issues.value))
const dirty = computed(() => JSON.stringify(toInput(draft.value)) !== baseline.value)
const hasCert = computed(() => draft.value.httpsMode !== 'none' && !!draft.value.certificateId)

const selPath = computed(() => draft.value.paths.find((p) => selected.value === `path:${p.key}`))
const selServer = computed(() => {
  for (const p of draft.value.paths) {
    const s = p.servers.find((x) => selected.value === `server:${x.key}`)
    if (s) return { path: p, server: s }
  }
  return undefined
})
const pathIndex = (key: string) => draft.value.paths.findIndex((p) => p.key === key)
const issuesOfPath = (key: string) => issues.value.filter((i) => i.field === `paths[${pathIndex(key)}]` || i.field.startsWith(`paths[${pathIndex(key)}].prefix`) || i.field === `paths[${pathIndex(key)}].servers`)
const issuesOfServer = (key: string) => issues.value.filter((i) => serverForField(draft.value, i.field)?.key === key)

function addPath() {
  const p = newPath('/new')
  draft.value.paths.push(p)
  selected.value = `path:${p.key}`
}
function addServer(pathKey: string, serverKey: string | null) {
  const p = draft.value.paths.find((x) => x.key === pathKey)
  if (!p || p.poolId) return
  if (serverKey) {
    if (moveServer(draft.value, serverKey, pathKey)) selected.value = `server:${serverKey}`
    return
  }
  const s = newServer()
  p.servers = p.servers.filter((x) => x.url.trim() !== '')
  p.servers.push(s)
  selected.value = `server:${s.key}`
}
function removePath(key: string) {
  draft.value.paths = draft.value.paths.filter((p) => p.key !== key)
  selected.value = 'domain'
}
function removeServer(pathKey: string, serverKey: string) {
  const p = draft.value.paths.find((x) => x.key === pathKey)
  if (!p) return
  p.servers = p.servers.filter((s) => s.key !== serverKey)
  if (!p.servers.length) p.servers.push(newServer())
  selected.value = `path:${p.key}`
}
function onHttps(v: { mode: HttpsMode; certificateId?: string; httpsOnly: boolean }) {
  draft.value.httpsMode = v.mode
  draft.value.certificateId = v.certificateId
  draft.value.httpsOnly = v.httpsOnly
}

function dragNew(ev: DragEvent, type: 'new-path' | 'new-server') {
  ev.dataTransfer?.setData('application/x-rustgate-map', JSON.stringify({ type }))
  ev.dataTransfer?.setData('text/plain', JSON.stringify({ type }))
}

async function save(): Promise<boolean> {
  busy.value = true
  error.value = null
  notice.value = null
  try {
    const r = await api.put<S['SiteSaved']>('/api/v1/sites', toInput(draft.value, gatewayId.value))
    notice.value = t('wizard.saved')
    const host = r.data.site.host
    if (host !== props.host) await router.replace(`/websites/${encodeURIComponent(host)}`)
    site.value = r.data.site
    draft.value = draftFromSite(r.data.site)
    baseline.value = JSON.stringify(toInput(draft.value))
    selected.value = 'domain'
    return true
  } catch (e) {
    if (e instanceof ApiError && e.code === 'site_changed') conflict.value = true
    const list = e instanceof ApiError ? ((e.details as { issues?: Issue[] } | undefined)?.issues ?? []) : []
    error.value = list.length ? list.filter((i) => i.severity === 'error').map(issueText).join(' ') : errorText(e)
    return false
  } finally {
    busy.value = false
  }
}

async function saveAndGoLive() {
  if (dirty.value && !(await save())) return
  if (!site.value) return
  busy.value = true
  try {
    outcome.value = await goLive(site.value.gateway_id)
    await load(site.value.host)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div :lang="lang" data-testid="site-editor">
    <div class="row spread">
      <h1>{{ t('editor.title', { host: site?.host ?? host }) }}</h1>
      <LangSwitch />
    </div>
    <ErrorBanner :error="error" />
    <div v-if="conflict" class="warning" role="alert">
      {{ t('editor.changed_elsewhere') }} <button class="secondary" data-testid="reload" @click="load(site?.host ?? host)">{{ t('editor.reload') }}</button>
    </div>
    <div v-if="notice" class="notice" role="status">{{ notice }}</div>
    <div v-if="outcome" :class="outcome.kind === 'live' ? 'notice' : 'warning'" role="status" data-testid="go-live-result">
      <template v-if="outcome.kind === 'live'">{{ t('golive.done') }}</template>
      <template v-else-if="outcome.kind === 'approval'">{{ t('golive.approval') }} <router-link :to="`/changes/${outcome.changeId}`">{{ t('golive.open_change') }}</router-link></template>
      <template v-else-if="outcome.kind === 'forbidden'">{{ t('golive.forbidden') }}</template>
      <template v-else-if="outcome.kind === 'invalid'">{{ t('golive.invalid', { issues: outcome.issues.join('; ') }) }}</template>
      <template v-else>{{ t('golive.failed', { error: outcome.error }) }}</template>
    </div>

    <div v-if="site" class="editor">
      <div class="panel">
        <div class="palette">
          <span class="muted small">{{ t('editor.palette') }}:</span>
          <span class="chip" draggable="true" data-testid="palette-path" @dragstart="dragNew($event, 'new-path')">＋ {{ t('editor.new_path') }}</span>
          <span class="chip" draggable="true" data-testid="palette-server" @dragstart="dragNew($event, 'new-server')">＋ {{ t('editor.new_server') }}</span>
        </div>
        <SiteMap
          :draft="draft"
          :https="hasCert"
          :https-only="hasCert && draft.httpsOnly"
          :health="health"
          :blocked="blocked"
          :selected="selected"
          editable
          @select="selected = $event"
          @drop-server="addServer"
          @drop-path="addPath"
        />
        <p class="muted small">{{ t('editor.select_hint') }}</p>
        <p v-for="i in issues" :key="i.field + i.code" class="issue" :class="i.severity" data-testid="issue">{{ issueText(i) }}</p>
        <div class="row">
          <span v-if="dirty" class="badge warn" data-testid="unsaved">{{ t('editor.unsaved') }}</span>
          <span v-if="checking" class="muted small">{{ t('check.running') }}</span>
          <button class="secondary" :disabled="busy || !dirty || !result?.ok" data-testid="save-site" @click="save">{{ t('wizard.save') }}</button>
          <button :disabled="busy || (dirty && !result?.ok)" data-testid="save-golive" @click="saveAndGoLive">🚀 {{ dirty ? t('wizard.save_golive') : t('golive.button') }}</button>
          <router-link to="/websites" class="button secondary">← {{ t('sites.title') }}</router-link>
        </div>
      </div>

      <aside class="panel stack" data-testid="inspector">
        <h2>{{ t('editor.inspector') }}</h2>
        <template v-if="selected === 'domain'">
          <label>{{ t('editor.domain') }} <input v-model="draft.host" class="mono" data-testid="inspector-host" /></label>
          <HttpsChooser :host="displayHost(draft.host)" :mode="draft.httpsMode" :certificate-id="draft.certificateId" :https-only="draft.httpsOnly" :gateway-id="gatewayId" @change="onHttps" />
          <button class="secondary" type="button" data-testid="inspector-add-path" @click="addPath">＋ {{ t('s3.add_path') }}</button>
        </template>
        <template v-else-if="selPath">
          <label>{{ t('s3.path') }} <input v-model="selPath.prefix" class="mono" data-testid="inspector-prefix" /></label>
          <label class="inline"><input v-model="selPath.stripPrefix" type="checkbox" /> {{ t('s3.strip') }}</label>
          <label class="inline"><input v-model="selPath.websocket" type="checkbox" /> {{ t('s3.websocket') }}</label>
          <p v-for="i in issuesOfPath(selPath.key)" :key="i.code" class="issue" :class="i.severity">{{ issueText(i) }}</p>
          <div v-if="!selPath.poolId" class="row">
            <button class="secondary" type="button" data-testid="inspector-add-server" @click="addServer(selPath.key, null)">＋ {{ t('s3.add_server') }}</button>
          </div>
          <button v-if="draft.paths.length > 1" class="danger" type="button" data-testid="inspector-remove-path" @click="removePath(selPath.key)">{{ t('s3.remove') }}</button>
        </template>
        <template v-else-if="selServer">
          <label>{{ t('editor.server_prompt') }}
            <input v-model="selServer.server.url" class="mono" :placeholder="t('s3.server_placeholder')" data-testid="inspector-server" />
          </label>
          <p v-for="i in issuesOfServer(selServer.server.key)" :key="i.code" class="issue" :class="i.severity">{{ issueText(i) }}</p>
          <button class="danger" type="button" data-testid="inspector-remove-server" @click="removeServer(selServer.path.key, selServer.server.key)">{{ t('s3.remove') }}</button>
        </template>
        <p v-else class="muted small">{{ t('editor.select_hint') }}</p>
      </aside>
    </div>
  </div>
</template>
