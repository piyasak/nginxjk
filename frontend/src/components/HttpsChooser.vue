<script setup lang="ts">
// HTTPS for one website: automatic (ACME), upload, an existing certificate, or none.
// The server checks the certificate against the host again when the site is saved.
import { computed, onMounted, ref } from 'vue'
import { api, ApiError, errorText, type S } from '../api/client'
import { issueText, t } from '../i18n'
import { can } from '../session'
import { displayHost, requestCertificate, sanCovers, type HttpsMode } from '../sites'

const props = defineProps<{ host: string; mode: HttpsMode; certificateId?: string; httpsOnly: boolean; gatewayId?: string }>()
const emit = defineEmits<{ change: [v: { mode: HttpsMode; certificateId?: string; httpsOnly: boolean }] }>()

const acme = ref<S['AcmeStatus'] | null>(null)
const certs = ref<S['CertificateView'][]>([])
const error = ref<string | null>(null)
const busy = ref(false)
const step = ref('')
const done = ref<string | null>(null)
const certFile = ref<File | null>(null)
const keyFile = ref<File | null>(null)

const host = computed(() => displayHost(props.host))
const canManage = computed(() => can('manage_certificates'))
const covering = computed(() => certs.value.filter((c) => c.sans.some((s) => sanCovers(s, host.value))))
const ca = computed(() => acme.value?.directory_label ?? "Let's Encrypt")
const chosen = computed(() => certs.value.find((c) => c.id === props.certificateId))

async function load() {
  try {
    acme.value = (await api.get<S['AcmeStatus']>('/api/v1/acme')).data
  } catch {
    acme.value = null
  }
  try {
    certs.value = (await api.get<S['CertificateView'][]>('/api/v1/certificates')).data
  } catch {
    certs.value = []
  }
}
// "Automatic" is the default, but it cannot be chosen while ACME is off: move the choice to
// a matching certificate already here, or to upload, so Next is never blocked silently.
onMounted(async () => {
  await load()
  if (props.mode === 'auto' && !props.certificateId && !acme.value?.enabled) pick(covering.value.length ? 'existing' : 'upload')
})

function pick(mode: HttpsMode) {
  error.value = null
  done.value = null
  const keep = mode === 'existing' && props.certificateId && covering.value.some((c) => c.id === props.certificateId)
  const certificateId = mode === 'none' ? undefined : keep ? props.certificateId : mode === 'existing' ? covering.value[0]?.id : undefined
  emit('change', { mode, certificateId, httpsOnly: props.httpsOnly })
}

async function auto() {
  busy.value = true
  error.value = null
  done.value = null
  try {
    const order = await requestCertificate(host.value, props.gatewayId, (s) => (step.value = s))
    if (order.status === 'valid' && order.certificate_id) {
      await load()
      emit('change', { mode: 'auto', certificateId: order.certificate_id, httpsOnly: props.httpsOnly })
      done.value = t('s2.issued', { date: new Date(chosenDate(order.certificate_id)).toLocaleDateString() })
    } else {
      const text = issueText({ code: order.error_code ?? 'acme_failed', message: order.error ?? '', params: { hosts: order.hosts.join(', ') } })
      error.value = order.error ? `${text} (${order.error})` : text
    }
  } catch (e) {
    error.value = e instanceof ApiError ? issueText({ code: e.code, message: errorText(e) }) : errorText(e)
  } finally {
    busy.value = false
  }
}

const chosenDate = (id: string) => certs.value.find((c) => c.id === id)?.not_after ?? ''

async function upload() {
  if (!certFile.value || !keyFile.value) return
  busy.value = true
  error.value = null
  done.value = null
  try {
    const form = new FormData()
    form.set('name', host.value)
    form.set('hosts', host.value)
    form.set('certificate', await certFile.value.text())
    form.set('private_key', await keyFile.value.text())
    if (props.gatewayId) form.set('gateway_id', props.gatewayId)
    const r = await api.post<S['CertificateView']>('/api/v1/certificates', form)
    await load()
    emit('change', { mode: 'upload', certificateId: r.data.id, httpsOnly: props.httpsOnly })
    done.value = t('s2.uploaded', { date: new Date(r.data.not_after).toLocaleDateString() })
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

const file = (ev: Event) => (ev.target as HTMLInputElement).files?.[0] ?? null
</script>

<template>
  <div data-testid="https-chooser">
    <p><b>{{ t('s2.label') }}</b></p>

    <label class="choice" :class="{ active: mode === 'auto' }" :aria-disabled="!acme?.enabled">
      <input type="radio" name="https" value="auto" :checked="mode === 'auto'" :disabled="!acme?.enabled" data-testid="https-auto" @change="pick('auto')" />
      {{ t('s2.auto') }}
      <div class="muted small">{{ acme?.enabled ? t('s2.auto.help', { ca }) : t('s2.auto.off') }}</div>
      <div v-if="acme?.staging" class="small warn">{{ t('s2.auto.staging') }}</div>
    </label>
    <div v-if="mode === 'auto' && acme?.enabled" class="path-box">
      <p v-if="!acme.ready" class="small">{{ t('s2.auto.terms', { ca }) }}</p>
      <p v-else-if="!canManage" class="small">{{ t('s2.no_permission') }}</p>
      <button v-else :disabled="busy || !host" data-testid="https-request" @click="auto">{{ busy ? t('s2.requesting', { step }) : t('s2.request') }}</button>
    </div>

    <label class="choice" :class="{ active: mode === 'upload' }">
      <input type="radio" name="https" value="upload" :checked="mode === 'upload'" data-testid="https-upload" @change="pick('upload')" />
      {{ t('s2.upload') }}
      <div class="muted small">{{ t('s2.upload.help') }}</div>
    </label>
    <div v-if="mode === 'upload'" class="path-box stack">
      <p v-if="!canManage" class="small">{{ t('s2.no_permission') }}</p>
      <template v-else>
        <label>{{ t('s2.cert_file') }} <input type="file" accept=".pem,.crt,.cer" data-testid="cert-file" @change="certFile = file($event)" /></label>
        <label>{{ t('s2.key_file') }} <input type="file" accept=".pem,.key" data-testid="key-file" @change="keyFile = file($event)" /></label>
        <button :disabled="busy || !certFile || !keyFile" data-testid="cert-upload" @click="upload">{{ t('s2.upload_button') }}</button>
      </template>
    </div>

    <label v-if="covering.length" class="choice" :class="{ active: mode === 'existing' }">
      <input type="radio" name="https" value="existing" :checked="mode === 'existing'" data-testid="https-existing" @change="pick('existing')" />
      {{ t('s2.existing') }}
      <select
        v-if="mode === 'existing'"
        :value="certificateId"
        :aria-label="t('s2.choose_cert')"
        data-testid="cert-select"
        @change="emit('change', { mode: 'existing', certificateId: ($event.target as HTMLSelectElement).value, httpsOnly })"
      >
        <option v-for="c in covering" :key="c.id" :value="c.id">{{ c.name }} ({{ c.source === 'acme' ? 'auto' : 'upload' }}, → {{ new Date(c.not_after).toLocaleDateString() }})</option>
      </select>
    </label>

    <label class="choice" :class="{ active: mode === 'none' }">
      <input type="radio" name="https" value="none" :checked="mode === 'none'" data-testid="https-none" @change="pick('none')" />
      {{ t('s2.none') }}
      <div class="muted small">{{ t('s2.none.help') }}</div>
    </label>

    <div v-if="done" class="notice" data-testid="https-done">{{ done }}</div>
    <div v-if="error" class="warning" role="alert" data-testid="https-error">{{ error }}</div>
    <p v-if="mode !== 'none' && certificateId" class="small muted">🔒 {{ chosen?.name }}</p>
    <label v-if="mode !== 'none' && certificateId" class="inline">
      <input type="checkbox" :checked="httpsOnly" data-testid="https-only" @change="emit('change', { mode, certificateId, httpsOnly: ($event.target as HTMLInputElement).checked })" />
      {{ t('s2.redirect') }}
    </label>
  </div>
</template>
