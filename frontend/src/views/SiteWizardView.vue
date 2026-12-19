<script setup lang="ts">
// Add a website in four steps (WS-03): address, HTTPS, where requests go, review.
// The map on the right updates as the user types; the server checks every change.
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, ApiError, errorText, type S } from '../api/client'
import ErrorBanner from '../components/ErrorBanner.vue'
import HttpsChooser from '../components/HttpsChooser.vue'
import LangSwitch from '../components/LangSwitch.vue'
import SiteMap from '../components/SiteMap.vue'
import { issueText, lang, t } from '../i18n'
import { can } from '../session'
import { blockedFromIssues, displayHost, emptyDraft, goLive, hasErrors, issuesFor, newPath, newServer, serverForField, toInput, type GoLive, type HttpsMode, type Issue } from '../sites'
import { useSiteCheck } from '../useSiteCheck'

const router = useRouter()
const draft = ref(emptyDraft())
const step = ref(1)
const gateway = ref<S['Gateway'] | null>(null)
const gatewayEtag = ref('')
const gatewayId = computed(() => gateway.value?.id)
const { result, checking, error: checkError } = useSiteCheck(draft, gatewayId)
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const busy = ref(false)
const outcome = ref<GoLive | null>(null)
const saved = ref<S['SiteSaved'] | null>(null)

onMounted(async () => {
  try {
    const list = (await api.get<S['Gateway'][]>('/api/v1/gateways')).data
    if (list[0]) {
      const r = await api.get<S['Gateway']>(`/api/v1/gateways/${list[0].id}`)
      gateway.value = r.data
      gatewayEtag.value = r.etag ?? ''
    }
  } catch (e) {
    error.value = errorText(e)
  }
})

const issues = computed<Issue[]>(() => result.value?.issues ?? [])
const hostIssues = computed(() => issuesFor(issues.value, 'host'))
const httpsIssues = computed(() => [...issuesFor(issues.value, 'certificate_id'), ...issuesFor(issues.value, 'https_only')])
const pathIssues = computed(() => issuesFor(issues.value, 'paths'))
const blocked = computed(() => blockedFromIssues(draft.value, issues.value))
const host = computed(() => displayHost(draft.value.host))
const hasCert = computed(() => draft.value.httpsMode !== 'none' && !!draft.value.certificateId)

const stepOk = computed(() => {
  if (checking.value) return false
  switch (step.value) {
    case 1:
      return !!host.value && !hasErrors(hostIssues.value)
    case 2:
      return draft.value.httpsMode === 'none' || (!!draft.value.certificateId && !hasErrors(httpsIssues.value))
    case 3:
      return !hasErrors(pathIssues.value)
    default:
      return !!result.value?.ok
  }
})

function onHttps(v: { mode: HttpsMode; certificateId?: string; httpsOnly: boolean }) {
  draft.value.httpsMode = v.mode
  draft.value.certificateId = v.certificateId
  draft.value.httpsOnly = v.httpsOnly
}

const pathFieldIssues = (i: number, sub: string) => issues.value.filter((x) => x.field === `paths[${i}].${sub}`)
const serverIssues = (i: number, key: string) => issues.value.filter((x) => x.field.startsWith(`paths[${i}].servers[`) && serverForField(draft.value, x.field)?.key === key)

async function approve(network: string) {
  if (!gateway.value) return
  error.value = null
  try {
    const r = await api.patch<S['Gateway']>(`/api/v1/gateways/${gateway.value.id}`, { approved_networks: [...gateway.value.approved_networks, network] }, gatewayEtag.value)
    gateway.value = r.data
    gatewayEtag.value = r.etag ?? ''
    notice.value = t('s3.approved', { network })
    draft.value = { ...draft.value } // re-check
  } catch (e) {
    error.value = errorText(e)
  }
}

async function save(thenGoLive: boolean) {
  busy.value = true
  error.value = null
  outcome.value = null
  try {
    saved.value = (await api.put<S['SiteSaved']>('/api/v1/sites', toInput(draft.value, gatewayId.value))).data
    notice.value = t('wizard.saved')
    if (thenGoLive) outcome.value = await goLive(saved.value.site.gateway_id)
  } catch (e) {
    const issues = e instanceof ApiError ? ((e.details as { issues?: Issue[] } | undefined)?.issues ?? []) : []
    error.value = issues.length ? issues.filter((i) => i.severity === 'error').map(issueText).join(' ') : errorText(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div :lang="lang" data-testid="site-wizard">
    <div class="row spread">
      <h1>{{ t('wizard.title') }}</h1>
      <LangSwitch />
    </div>
    <ol class="steps" :aria-label="t('wizard.step', { n: step })">
      <li v-for="n in 4" :key="n" :class="{ current: n === step, done: n < step }" :aria-current="n === step ? 'step' : undefined">{{ n }}. {{ t(`wizard.s${n}`) }}</li>
    </ol>
    <ErrorBanner :error="error ?? checkError" />
    <div v-if="notice" class="notice" role="status">{{ notice }}</div>

    <div class="wizard">
      <div class="panel stack">
        <!-- 1: address -->
        <template v-if="step === 1">
          <label>{{ t('s1.label') }}
            <input v-model="draft.host" name="host" :placeholder="t('s1.placeholder')" autocomplete="off" autofocus data-testid="site-host" />
          </label>
          <p class="muted small">{{ t('s1.help') }}</p>
          <p v-for="i in hostIssues" :key="i.code" class="issue" :class="i.severity" data-testid="issue">{{ issueText(i) }}</p>
        </template>

        <!-- 2: HTTPS -->
        <template v-else-if="step === 2">
          <HttpsChooser :host="draft.host" :mode="draft.httpsMode" :certificate-id="draft.certificateId" :https-only="draft.httpsOnly" :gateway-id="gatewayId" @change="onHttps" />
          <p v-for="i in httpsIssues" :key="i.code" class="issue" :class="i.severity" data-testid="issue">{{ issueText(i) }}</p>
        </template>

        <!-- 3: where requests go -->
        <template v-else-if="step === 3">
          <p class="muted small">{{ t('s3.help') }}</p>
          <div v-for="(p, i) in draft.paths" :key="p.key" class="path-box stack" data-testid="path-box">
            <div class="row">
              <label>{{ t('s3.path') }} <input v-model="p.prefix" class="mono" :name="`prefix-${i}`" data-testid="path-prefix" /></label>
              <button v-if="draft.paths.length > 1" class="secondary" type="button" @click="draft.paths.splice(i, 1)">{{ t('s3.remove') }}</button>
            </div>
            <p v-for="x in pathFieldIssues(i, 'prefix')" :key="x.code" class="issue" :class="x.severity" data-testid="issue">{{ issueText(x) }}</p>
            <div>{{ t('s3.servers') }}</div>
            <div v-for="(s, j) in p.servers" :key="s.key">
              <div class="row">
                <input v-model="s.url" class="mono" :placeholder="t('s3.server_placeholder')" :aria-label="t('s3.servers')" data-testid="server-url" />
                <button v-if="p.servers.length > 1" class="secondary" type="button" @click="p.servers.splice(j, 1)">✕</button>
              </div>
              <template v-for="x in serverIssues(i, s.key)" :key="x.code">
                <p class="issue" :class="x.severity" data-testid="issue">{{ issueText(x) }}</p>
                <button v-if="x.code === 'server_needs_approval' && can('manage_allowlists') && x.params.network" class="secondary" type="button" data-testid="approve-network" @click="approve(x.params.network)">
                  {{ t('s3.approve', { network: x.params.network }) }}
                </button>
              </template>
            </div>
            <p v-for="x in pathFieldIssues(i, 'servers')" :key="x.code" class="issue" :class="x.severity" data-testid="issue">{{ issueText(x) }}</p>
            <div class="row">
              <button class="secondary" type="button" data-testid="add-server" @click="p.servers.push(newServer())">＋ {{ t('s3.add_server') }}</button>
              <label class="inline"><input v-model="p.stripPrefix" type="checkbox" /> {{ t('s3.strip') }}</label>
              <label class="inline"><input v-model="p.websocket" type="checkbox" /> {{ t('s3.websocket') }}</label>
            </div>
          </div>
          <button class="secondary" type="button" data-testid="add-path" @click="draft.paths.push(newPath(''))">＋ {{ t('s3.add_path') }}</button>
        </template>

        <!-- 4: review -->
        <template v-else>
          <p>{{ t('s4.summary', { scheme: hasCert ? 'https' : 'http', host }) }}</p>
          <ul>
            <li v-for="p in result?.paths ?? []" :key="p.prefix"><span class="mono">{{ p.prefix }}</span> → <span class="mono">{{ p.servers.join(', ') }}</span></li>
          </ul>
          <p v-for="i in issues" :key="i.field + i.code" class="issue" :class="i.severity" data-testid="issue">{{ issueText(i) }}</p>
          <p class="muted small">{{ t('s4.drafts') }}</p>
          <div v-if="!saved" class="row">
            <button :disabled="busy || !stepOk" data-testid="save-site" class="secondary" @click="save(false)">{{ t('wizard.save') }}</button>
            <button :disabled="busy || !stepOk" data-testid="save-golive" @click="save(true)">🚀 {{ t('wizard.save_golive') }}</button>
          </div>
          <div v-if="outcome" :class="outcome.kind === 'live' ? 'notice' : 'warning'" role="status" data-testid="go-live-result">
            <template v-if="outcome.kind === 'live'">{{ t('golive.done') }}</template>
            <template v-else-if="outcome.kind === 'approval'">{{ t('golive.approval') }} <router-link :to="`/changes/${outcome.changeId}`">{{ t('golive.open_change') }}</router-link></template>
            <template v-else-if="outcome.kind === 'forbidden'">{{ t('golive.forbidden') }}</template>
            <template v-else-if="outcome.kind === 'invalid'">{{ t('golive.invalid', { issues: outcome.issues.join('; ') }) }}</template>
            <template v-else>{{ t('golive.failed', { error: outcome.error }) }}</template>
          </div>
          <router-link v-if="saved" to="/websites" class="button secondary" data-testid="back-to-sites">← {{ t('sites.title') }}</router-link>
        </template>

        <p v-if="checking && host" class="muted small">{{ t('check.running') }}</p>
        <div class="row">
          <button v-if="step > 1 && !saved" class="secondary" type="button" data-testid="wizard-back" @click="step--">{{ t('wizard.back') }}</button>
          <button v-if="step < 4" type="button" :disabled="!stepOk" data-testid="wizard-next" @click="step++">{{ t('wizard.next') }}</button>
          <button v-if="!saved" class="link-dark" type="button" @click="router.push('/websites')">{{ t('wizard.cancel') }}</button>
        </div>
      </div>

      <div class="panel">
        <SiteMap :draft="draft" :https="hasCert" :https-only="hasCert && draft.httpsOnly" :blocked="blocked" />
      </div>
    </div>
  </div>
</template>
