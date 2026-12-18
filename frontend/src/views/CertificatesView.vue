<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, errorText, type S } from '../api/client'
import { can } from '../session'
import { dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'

const certs = ref<S['CertificateView'][]>([])
const error = ref<string | null>(null)
const notice = ref<string | null>(null)
const form = reactive({ name: '', certificate_id: '', hosts: '', certificate: '', private_key: '' })

async function load() {
  try {
    certs.value = (await api.get<S['CertificateView'][]>('/api/v1/certificates')).data
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)

function daysLeft(c: S['CertificateView']): number {
  return Math.floor((new Date(c.not_after).getTime() - Date.now()) / 86_400_000)
}

async function readFile(ev: Event, field: 'certificate' | 'private_key') {
  const f = (ev.target as HTMLInputElement).files?.[0]
  if (f) form[field] = await f.text()
}

async function upload() {
  error.value = null
  notice.value = null
  const fd = new FormData()
  fd.set('name', form.name)
  if (form.certificate_id) fd.set('certificate_id', form.certificate_id)
  if (form.hosts) fd.set('hosts', form.hosts)
  fd.set('certificate', form.certificate)
  fd.set('private_key', form.private_key)
  try {
    const r = await api.post<S['CertificateView']>('/api/v1/certificates', fd)
    notice.value = `Stored ${r.data.name} (expires ${dt(r.data.not_after)}). The private key is encrypted at rest and is never shown again.`
    Object.assign(form, { name: '', certificate_id: '', hosts: '', certificate: '', private_key: '' })
    await load()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    form.private_key = ''
  }
}
</script>

<template>
  <h1>Certificates</h1>
  <ErrorBanner :error="error" />
  <div v-if="notice" class="notice">{{ notice }}</div>
  <table data-testid="certs-table">
    <thead><tr><th>Name</th><th>SANs</th><th>Issuer</th><th>Expires</th><th>Routes</th><th>Fingerprint</th></tr></thead>
    <tbody>
      <tr v-for="c in certs" :key="c.id">
        <td>{{ c.name }} <span class="small muted">v{{ c.version }}</span></td>
        <td class="mono">{{ c.sans.join(', ') }}</td>
        <td class="small">{{ c.issuer }}</td>
        <td>
          {{ dt(c.not_after) }}
          <span class="badge" :class="daysLeft(c) < 0 ? 'bad' : daysLeft(c) <= (c.expiry_alert_days ?? 21) ? 'warn' : 'ok'">
            {{ daysLeft(c) < 0 ? 'expired' : `${daysLeft(c)}d` }}
          </span>
        </td>
        <td>{{ c.routes.length }}</td>
        <td class="mono">{{ c.fingerprint_sha256.slice(0, 23) }}…</td>
      </tr>
      <tr v-if="!certs.length"><td colspan="6" class="muted">No certificates.</td></tr>
    </tbody>
  </table>

  <div v-if="can('manage_certificates')" class="panel">
    <h2>Upload or rotate</h2>
    <form class="stack" data-testid="cert-form" @submit.prevent="upload">
      <div class="row">
        <label>Name <input v-model="form.name" name="cert_name" required /></label>
        <label>Rotate existing
          <select v-model="form.certificate_id"><option value="">new certificate</option><option v-for="c in certs" :key="c.id" :value="c.id">{{ c.name }}</option></select>
        </label>
        <label>Hosts it must cover (optional) <input v-model="form.hosts" placeholder="app.example.com, *.example.com" size="36" /></label>
      </div>
      <div class="row">
        <label>Certificate chain (PEM) <input type="file" accept=".pem,.crt" @change="readFile($event, 'certificate')" /></label>
        <label>Private key (PEM) <input type="file" accept=".pem,.key" @change="readFile($event, 'private_key')" /></label>
      </div>
      <label>…or paste certificate PEM <textarea v-model="form.certificate" name="certificate" rows="4" /></label>
      <label>…or paste private key PEM <textarea v-model="form.private_key" name="private_key" rows="4" autocomplete="off" /></label>
      <button type="submit" data-testid="upload-cert" :disabled="!form.certificate || !form.private_key">Validate and store</button>
    </form>
  </div>
</template>
