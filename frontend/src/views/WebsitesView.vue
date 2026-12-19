<script setup lang="ts">
// Websites (WS-03): every site as a flow map, with one Go live button.
import { computed, onMounted, ref } from 'vue'
import { api, errorText, qs, type S } from '../api/client'
import ErrorBanner from '../components/ErrorBanner.vue'
import LangSwitch from '../components/LangSwitch.vue'
import SiteMap from '../components/SiteMap.vue'
import { lang, t } from '../i18n'
import { useLive } from '../live'
import { can } from '../session'
import { blockedFromSite, draftFromSite, goLive, healthByRoute, type GoLive } from '../sites'

const list = ref<S['SiteList'] | null>(null)
const health = ref<ReturnType<typeof healthByRoute>>({})
const error = ref<string | null>(null)
const busy = ref(false)
const outcome = ref<GoLive | null>(null)

async function load() {
  error.value = null
  try {
    list.value = (await api.get<S['SiteList']>('/api/v1/sites')).data
  } catch (e) {
    error.value = errorText(e)
  }
  try {
    health.value = healthByRoute((await api.get<S['Overview']>('/api/v1/overview')).data.routes)
  } catch {
    health.value = {}
  }
}
onMounted(load)
useLive(['routes', 'pools', 'certificates', 'revisions', 'changes', 'gateways'], load)

const cards = computed(() =>
  (list.value?.sites ?? []).map((s) => {
    const d = draftFromSite(s)
    return { site: s, draft: d, blocked: blockedFromSite(d, s) }
  }),
)
const pending = computed(() => (list.value?.sites ?? []).some((s) => s.status !== 'live') || (list.value?.pending_removals.length ?? 0) > 0)
const canEdit = computed(() => can('save_route_draft'))

async function publish() {
  if (!list.value) return
  busy.value = true
  outcome.value = null
  try {
    outcome.value = await goLive(list.value.gateway_id)
  } finally {
    busy.value = false
    await load()
  }
}

async function remove(s: S['Site']) {
  if (!confirm(t('sites.delete.confirm', { host: s.host }))) return
  error.value = null
  try {
    await api.del(`/api/v1/sites${qs({ host: s.host, digest: s.digest, gateway_id: s.gateway_id })}`)
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <div :lang="lang" data-testid="websites">
    <div class="row spread">
      <h1>{{ t('sites.title') }}</h1>
      <LangSwitch />
    </div>
    <p class="muted">{{ t('sites.intro') }}</p>
    <ErrorBanner :error="error" />

    <div class="row" style="margin-bottom: 12px">
      <router-link v-if="canEdit" to="/websites/new" class="button" data-testid="add-site">＋ {{ t('sites.add') }}</router-link>
      <button v-if="pending" :disabled="busy" data-testid="go-live" @click="publish">🚀 {{ busy ? t('golive.busy') : t('golive.button') }}</button>
      <span v-if="pending" class="muted small">{{ t('golive.hint') }}</span>
    </div>

    <div v-if="outcome" :class="outcome.kind === 'live' ? 'notice' : 'warning'" role="status" data-testid="go-live-result">
      <template v-if="outcome.kind === 'live'">{{ t('golive.done') }}</template>
      <template v-else-if="outcome.kind === 'approval'">
        {{ t('golive.approval') }} <router-link :to="`/changes/${outcome.changeId}`">{{ t('golive.open_change') }}</router-link>
      </template>
      <template v-else-if="outcome.kind === 'forbidden'">{{ t('golive.forbidden') }}</template>
      <template v-else-if="outcome.kind === 'invalid'">{{ t('golive.invalid', { issues: outcome.issues.join('; ') }) }}</template>
      <template v-else>{{ t('golive.failed', { error: outcome.error }) }}</template>
    </div>

    <div v-if="list?.pending_removals.length" class="warning small">{{ t('sites.pending_removals', { hosts: list.pending_removals.join(', ') }) }}</div>

    <div v-if="list && !list.sites.length" class="panel" data-testid="sites-empty">{{ t('sites.empty') }}</div>

    <div v-for="c in cards" :key="c.site.host" class="panel stack" data-testid="site-card" :data-host="c.site.host">
      <div class="row spread">
        <h2 class="mono" style="margin: 0">{{ c.site.host }}</h2>
        <span class="badge" :class="c.site.status === 'live' ? 'ok' : 'warn'" data-testid="site-status">{{ t(`sites.status.${c.site.status}`) }}</span>
      </div>
      <SiteMap :draft="c.draft" :https="!!c.site.certificate" :https-only="c.site.https_only" :health="health" :blocked="c.blocked" />
      <div v-if="canEdit" class="row">
        <router-link :to="`/websites/${encodeURIComponent(c.site.host)}`" class="button secondary" data-testid="edit-site">{{ t('sites.edit') }}</router-link>
        <button class="secondary" data-testid="delete-site" @click="remove(c.site)">{{ t('sites.delete') }}</button>
      </div>
    </div>
  </div>
</template>
